#!/usr/bin/env python3
"""Serial helper for the ZTE ZXHN E2628 U-Boot recovery.

The dialogue below was recovered from the router's U-Boot image (2013.04, 2023-04-02):

  power-on  ...  "*** Press 1 means entering boot mode***"    3 s window, only '1' opens it
                "cspboot:1442 Entering boot mode ..."
                "*** Please input bootmode password: ***"     <= 16 chars, CR ends it, echoed as '*'
                "\nHit 1 to upgrade software version"
                "Hit any key to stop autoboot:  3 "           a key here is needed, or autorun runs
                "=> "

Nothing is ever written to the port unless the subcommand says so:

  ports            list serial ports (nothing is opened)
  capture          log only - sends nothing at all
  enter            automate the three key presses that lead to the "=> " prompt
  run              send a command script, one command per prompt, each one checked first
  shell            interactive console - every line is checked before it is sent
  tftp             read-only TFTP server bound to a single address
  check-script     offline: check a command script against the gate
  set-password     store the boot-mode password in a local file (not echoed)
  verify-password  compare the stored password with the SHA-1 digest inside U-Boot
  selftest         offline: gate, masking, the enter/run state machines and the TFTP server

The gate is a whitelist. U-Boot commands that write flash, save the environment, start
"upgrade" paths, touch the watchdog or poke memory are never sent by this tool.
"""
import argparse
import getpass
import hashlib
import queue
import re
import shlex
import socket
import struct
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_IMAGE = HERE.parent.parent / "recon-claude-20261211" / "ghidra" / "uboot-proper-0x20800.bin"
IMAGE_BASE = 0x47F00000
DIGEST_SLOT = 0x47F13D54          # literal slot holding the pointer to the 20-byte SHA-1 digest

BAUD = 115200
PROMPT = "=> "
BANNER = "Press 1 means entering boot mode"
ENTERING = "Entering boot mode"
PASS_PROMPT = "Please input bootmode password"
PASS_ECHO = "input passwd = "
PASS_COMPLAINT = ("passwd is error,", "passwd is too long,")
MAIN_LOOP = "Hit 1 to upgrade software version"
AUTOBOOT = "Hit any key to stop autoboot"
BOOTING = "Booting image"

SLOT_B_START, SLOT_B_END = 0x2500000, 0x3A20000     # kernel + rootfs of slot B
SLOT_B_HEADER = ("erase", "0x3a20000", "0x20000")   # the slot-B version header, one erase block
BLOCK = 0x20000                                     # the chip's erase block
READBACK = 0x44000000                               # where a written slot is read back to for cmp
OVERLAY_START, OVERLAY_SIZE = 0x3A40000, 0x8C0000   # rootfs_data: the overlay of the system image
RAM_MARGIN = 0x100000                              # kept free below U-Boot's stack
RAM_CHECK_FROM = 0x400000                           # transfers this large are checked against bdinfo first

# On the real board (2026-12-21 23:20:03) kernel lines cut into the image's prompt line, so the
# prompt never appears as one string in the raw text:
#     Please press Enter to act[    3.955905] random: crng init done
#     ivate this conso[    3.960918] procd: - init -
#     le.
# Everything that is matched on the port therefore goes through without_kernel_messages().
KERNEL_MESSAGE = re.compile(r"\[\s*\d+\.\d+\][^\r\n]*(?:\r\n|\r|\n)?")


def without_kernel_messages(text):
    """Text with every kernel-message chunk ('[    3.955905] ...' up to its line end) removed."""
    return KERNEL_MESSAGE.sub("", text)
LOADADDR = 0x42000000            # where images are downloaded; U-Boot itself lives from UBOOT_BASE up
UBOOT_BASE = 0x47F00000
UBOOT_RELOCADDR = 0x4FF83000                     # bdinfo's relocaddr on this board (seen 2026-12-23 06:26): U-Boot's code
                                                 # at the top of the RAM, its heap and data below, the stack below those
SYSRQ_WINDOW = 5.0                               # the kernel's serial SysRq stays armed this long after a BREAK

# Whitelist. SAFE never changes persistent state; ENV is RAM-only (saveenv is never allowed);
# BOOT leaves or restarts U-Boot and needs --allow-boot. Only names that are really in this
# U-Boot's command table (43 entries, uboot-re\cmdtable.txt) are listed: it has no crc32, iminfo
# or imlist command, so a downloaded image is verified by bootm itself ("Verifying Checksum").
SAFE = {"help", "?", "version", "bdinfo", "coninfo", "printenv", "base", "md", "echo", "sleep",
        "itest", "ping"}
ENV = {"setenv"}
BOOT = {"bootm", "bootz", "bootk", "reset"}
NAND_READ = {"info", "device", "bad", "dump", "read"}
MII_READ = {"info", "read", "device"}


# --------------------------------------------------------------------------- gate

HEX = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
DEC = re.compile(r"[0-9]+")


def _num(token):
    """A number the way U-Boot reads one (simple_strtoul, base 16): hex digits, with or without 0x,
    and nothing else in the token. Python reads "0x250_0000" or "+0x2500000" as 0x2500000; U-Boot
    stops at the first other character (0x250, or 0) - such a token is no number here."""
    return int(token, 16) if HEX.fullmatch(token) else None


def check_command(cmd, allow_boot=False, allow_flash=False, allow_erase=False, allow_header=False,
                  allow_overlay=False):
    """Check one U-Boot command. Returns (ok, reason, flags), flags a subset of
    {"tftp", "boot", "erase", "flash", "ping"}."""
    parts = cmd.split()
    if not parts:
        return True, "empty", set()
    name = parts[0].lower()
    args = parts[1:]
    flags = set()

    if name == "nand":
        if not args:
            return False, "bare 'nand' - use 'help nand'", flags
        sub = args[0].lower()          # the plain names only: "nand erase.chip" is not "nand erase"
        if sub in NAND_READ:
            if sub == "bad":
                flags.add("badblocks")       # the answer is judged after the command (send_command)
            # nand read <memory address> <flash offset> <size>: into the download area only, and never past U-Boot
            if sub == "read":
                if len(args) != 4:
                    return False, "usage: nand read 0x%x <offset> <size>" % LOADADDR, flags
                # LOADADDR: an image to boot; READBACK: a slot read back to be compared with it
                addr, off, size = (_num(a) for a in args[1:4])
                if addr not in (LOADADDR, READBACK) or None in (off, size) or size <= 0 \
                        or size > UBOOT_BASE - addr:
                    return False, "nand read is only allowed into 0x%x (boot) or 0x%x (read-back), " \
                                     "at most the bytes up to 0x%x" % (LOADADDR, READBACK, UBOOT_BASE), flags
            return True, "nand %s (read-only)" % sub, flags
        if sub == "erase":
            if args[0].lower() == SLOT_B_HEADER[0] and len(args) == 3 \
                    and [a.lower() for a in args[1:]] == list(SLOT_B_HEADER[1:]):
                if not allow_erase:
                    return False, "nand erase writes flash - needs --allow-erase", flags
                flags.add("erase")
                return True, "nand erase of the slot-B version header only", flags
            # the kernel and rootfs area of slot B, whole erase blocks (E2628-R11: written first)
            off, size = (_num(a) for a in args[1:3]) if len(args) == 3 else (None, None)
            if allow_flash and off is not None and size is not None and size > 0 \
                    and off % BLOCK == 0 and size % BLOCK == 0 and SLOT_B_START <= off and off + size <= SLOT_B_END:
                flags.add("flash")
                return True, "nand erase inside slot B (kernel and rootfs area), whole blocks", flags
            # rootfs_data behind the version header: the overlay of the system image, outside every
            # checksum of the bootloader; whole blocks of it, only with --allow-overlay
            if allow_overlay and len(args) == 3 and args[1].lower() == "0x3a40000" \
                    and args[2].lower() in ("0x8c0000", "0x20000"):
                flags.add("overlay")
                return True, "nand erase of rootfs_data, the overlay partition behind the version header", flags
            return False, ("nand erase is only allowed as: nand erase %s %s (needs --allow-erase), or whole "
                           "erase blocks inside slot B 0x%x..0x%x (needs --allow-flash), or "
                           "nand erase 0x3a40000 0x8c0000 (rootfs_data, needs --allow-overlay)") % (
                SLOT_B_HEADER[1:] + (SLOT_B_START, SLOT_B_END)), flags
        if sub == "write":
            # nand write <memory address> <flash offset> <size>: always from the download address
            addr = _num(args[1]) if len(args) == 4 else None
            off, size = (_num(a) for a in args[2:4]) if len(args) == 4 else (None, None)
            if allow_flash and addr == LOADADDR and off is not None and size is not None and size > 0 \
                    and SLOT_B_START <= off and off + size <= SLOT_B_END:
                flags.add("flash")
                return True, "nand write inside slot B", flags
            # the version header of slot B, the one block that makes the slot bootable: written last
            # (E2628-R11), and only as this exact command
            if allow_header and addr == LOADADDR and off == 0x3A20000 and size == BLOCK:
                flags.add("header")
                return True, "nand write of the slot-B version header block", flags
            # the first block of rootfs_data with jffs2's end-of-filesystem marker: a fallback, only as this command
            if allow_overlay and addr == LOADADDR and off == OVERLAY_START and size == BLOCK:
                flags.add("overlay")
                return True, "nand write of the overlay marker block (first block of rootfs_data)", flags
            return False, ("nand write is only allowed from 0x%x inside slot B (0x%x..0x%x, needs --allow-flash), "
                           "or as 'nand write 0x%x 0x3a20000 0x20000' (needs --allow-header), or as "
                           "'nand write 0x%x 0x3a40000 0x20000' (needs --allow-overlay)") % (
                LOADADDR, SLOT_B_START, SLOT_B_END, LOADADDR, LOADADDR), flags
        return False, "'nand %s' is not allowed" % sub, flags
    if name in ("cmp", "cmp.b"):
        # cmp[.b] <address> <address> <count>: compares memory and changes nothing; only inside
        # the RAM this tool uses, below U-Boot. The answer is judged after the command (send_command).
        nums = [_num(a) for a in args]
        if len(nums) != 3 or None in nums or nums[2] <= 0 \
                or not all(LOADADDR <= a and a + nums[2] <= UBOOT_BASE for a in nums[:2]):
            return False, "cmp compares two ranges inside 0x%x..0x%x: cmp.b <address> <address> <count>" % (
                LOADADDR, UBOOT_BASE), flags
        flags.add("compare")
        return True, "cmp (read-only: compares memory)", flags
    if name == "mii":
        sub = args[0].lower() if args else "info"
        if sub in MII_READ:
            return True, "mii %s (read-only)" % sub, flags
        return False, "'mii %s' is not allowed" % sub, flags
    if name == "setenv":
        # Only the two addresses a download needs, as a plain IPv4 address. Any other variable could
        # change how U-Boot boots: "verify n" skips bootm's checksum, "autostart yes" boots what tftp
        # downloads, "bootcmd" and "preboot" run commands.
        if len(args) == 2 and args[0].lower() in ("ipaddr", "serverip") and IPV4.fullmatch(args[1]) \
                and all(int(p) < 256 for p in args[1].split(".")):
            return True, "setenv %s (RAM only, saveenv is never sent)" % args[0].lower(), flags
        return False, "setenv is only allowed as 'setenv ipaddr <address>' or "\
                     "'setenv serverip <address>', with a plain IPv4 address", flags
    if name == "tftp":
        # tftp [loadAddress] [bootfilename]: the address must be given and is fixed, so that a typo -
        # or a changed 'loadaddr' variable - cannot aim a download at U-Boot itself
        if len(args) != 2 or _num(args[0]) != LOADADDR:
            return False, "tftp must name the load address and a file, and only this address: tftp 0x%x <file>" % (
                LOADADDR), flags
        flags.add("tftp")
        return True, "tftp (download to 0x%x)" % LOADADDR, flags
    if name in BOOT:
        flags.add("boot")
        if not allow_boot:
            return False, "'%s' leaves U-Boot - needs --allow-boot" % name, flags
        return True, "%s (allowed by --allow-boot)" % name, flags
    if name == "ping":
        # whether the host answered is judged from the device's text after the command (send_command)
        flags.add("ping")
        return True, "ping (read-only)", flags
    if name in SAFE:
        return True, "%s (read-only)" % name, flags
    if name in ENV:
        return True, "%s (RAM only)" % name, flags
    return False, "'%s' is not on the whitelist" % name, flags


def check_line(line, allow_boot=False, allow_flash=False, allow_erase=False, allow_header=False,
               allow_overlay=False):
    """Check a whole input line: 'a; b; c' is checked part by part. Nothing is allowed if any
    part is refused."""
    line = line.strip()
    flags = set()
    if "\\" in line or "$(" in line or "`" in line:
        return False, "no substitution or continuation characters", flags
    if any(c in line for c in "|&<>"):
        # pipes, "&&", background and redirection: with a command parser that understands them a
        # second command could run that was never checked as one
        return False, "no pipes, '&&', background or redirection", flags
    if not all(32 <= ord(c) <= 126 for c in line):
        # U-Boot splits a command line at spaces and tabs only, Python at more kinds of whitespace,
        # and the serial line carries the printable set
        return False, "only printable ASCII characters (no tabs, no control characters)", flags
    for part in line.split(";"):
        ok, reason, f = check_command(part.strip(), allow_boot, allow_flash, allow_erase, allow_header, allow_overlay)
        flags |= f
        if not ok:
            return False, reason, flags
    return True, "ok", flags


# --------------------------------------------------------------------------- logging

class Masker:
    """Replaces every occurrence of a secret byte string in a stream, even split across pushes.

    Everything from the last position where a secret could start is held back until the next
    push decides, so only complete occurrences are ever emitted (already masked)."""

    def __init__(self, secrets):
        self.secrets = [s for s in secrets if s]
        self.pending = b""

    def push(self, data):
        buf = self.pending + data
        cut = len(buf)
        for s in self.secrets:
            for k in range(min(len(s) - 1, len(buf)), 0, -1):
                if buf.endswith(s[:k]):            # a secret may have started here
                    cut = min(cut, len(buf) - k)
        out, self.pending = buf[:cut], buf[cut:]
        return self._mask(out)

    def flush(self):
        out, self.pending = self.pending, b""
        # what is left is the start of a secret that never completed: do not reveal that either
        for s in self.secrets:
            if out and s.startswith(out):
                out = b"*" * len(out)
        return self._mask(out)

    def _mask(self, data):
        for s in self.secrets:
            data = data.replace(s, b"*" * len(s))
        return data


def mask_passwd_line(line):
    """Hide what U-Boot echoes back after a refused boot-mode password."""
    p = line.find(PASS_ECHO)
    if p < 0:
        return line
    head = line[:p + len(PASS_ECHO)]
    end = line.find("\n", p)
    if end > 0 and line[end - 1] == "\r":
        end -= 1
    return head + "<masked>" + (line[end:] if end >= 0 else "")


class Logger:
    """Timestamped text log plus the raw byte stream (both with secrets masked)."""

    def __init__(self, outdir, tag, secrets=()):
        outdir = Path(outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.txt_path = outdir / ("%s-%s.log" % (tag, stamp))
        self.raw_path = outdir / ("%s-%s.raw" % (tag, stamp))
        self.txt = open(self.txt_path, "w", encoding="utf-8", newline="\n")
        self.raw = open(self.raw_path, "wb")
        self.mask = Masker([s for s in secrets if s])
        self.closed = False                 # bytes that arrive after close() are dropped, not written
        self.t0 = time.monotonic()
        self.partial = ""
        self.lock = threading.Lock()

    def rx(self, data):
        if self.closed:
            return
        with self.lock:
            if self.closed:
                return
            masked = self.mask.push(data)
            self.raw.write(masked)
            self.raw.flush()
            self._text(masked.decode("utf-8", "replace"))

    def note(self, msg):
        with self.lock:
            self._drain()
            self._emit("### " + msg + "\n")

    def add_secret(self, secret):
        """A secret learned only after the logger was built (a password typed at run time) is
        masked in both logs from then on."""
        with self.lock:
            if secret:
                self.mask.secrets.append(secret)

    def tx(self, what):
        with self.lock:
            self._drain()
            self._emit(">>> sent: " + what + "\n")

    def _text(self, s):
        s = (self.partial + s).replace("\r\n", "\n").replace("\r", "\n")
        pieces = s.split("\n")
        self.partial = pieces.pop()
        for line in pieces:
            self._emit(line + "\n")

    def _drain(self):
        if self.partial:
            line, self.partial = self.partial, ""
            self._emit(line + "\n")

    def _emit(self, line):
        line = mask_passwd_line(line)
        now = time.monotonic() - self.t0
        self.txt.write("[%s +%8.3f] %s" % (datetime.now().strftime("%H:%M:%S.%f")[:-3], now, line))
        self.txt.flush()
        sys.stdout.write("[%7.3f] %s" % (now, line))
        sys.stdout.flush()

    def close(self):
        with self.lock:
            self.closed = True
            tail = self.mask.flush()
            if tail:
                self.raw.write(tail)
                self._text(tail.decode("utf-8", "replace"))
            self._drain()
            self.txt.close()
            self.raw.close()


# --------------------------------------------------------------------------- transports

class SerialTransport:
    def __init__(self, port, baud=BAUD):
        import serial                     # pyserial, only needed when a real port is used
        self.ser = serial.Serial(port=None, baudrate=baud, bytesize=8, parity="N", stopbits=1,
                                 timeout=0.05, write_timeout=5)
        self.ser.port = port
        self.ser.dtr = False              # never toggle modem lines: no accidental board reset
        self.ser.rts = False
        try:
            self.ser.open()
        except Exception as e:            # noqa: BLE001 - reported to the user verbatim
            raise SystemExit("cannot open %s: %s" % (port, e))

    def read(self):
        return self.ser.read(4096)

    def write(self, data):
        self.ser.write(data)
        self.ser.flush()

    def close(self):
        self.ser.close()


class PipeTransport:
    """In-memory duplex used by the self-test."""

    def __init__(self, to_device, from_device):
        self.to_device, self.from_device = to_device, from_device

    def read(self):
        chunks = []
        try:
            chunks.append(self.from_device.get(timeout=0.05))
            while True:
                chunks.append(self.from_device.get_nowait())
        except queue.Empty:
            pass
        return b"".join(chunks)

    def write(self, data):
        self.to_device.put(data)

    def close(self):
        pass


class Console:
    """Reader thread plus wait helpers on top of a transport."""

    def __init__(self, transport, logger):
        self.t, self.log = transport, logger
        self.buf = bytearray()
        self.cv = threading.Condition()
        self.err = None
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self):
        while True:
            try:
                data = self.t.read()
            except Exception as e:        # noqa: BLE001 - stored and re-raised to the caller
                self.err = e
                with self.cv:
                    self.cv.notify_all()
                break
            if data:
                self.log.rx(data)
                with self.cv:
                    self.buf += data
                    self.cv.notify_all()

    def mark(self):
        with self.cv:
            return len(self.buf)

    def since(self, mark):
        with self.cv:
            return bytes(self.buf[mark:]).decode("utf-8", "replace")

    def clean_since(self, mark):
        """since(mark) with kernel-message chunks removed - the form every needle is looked for in."""
        return without_kernel_messages(self.since(mark))

    def send(self, data, what):
        if self.err:
            raise SystemExit("serial port failed: %s" % self.err)
        self.t.write(data)
        self.log.tx(what)

    def wait_for(self, needles, mark, timeout, stops=()):
        """Index of the first needle seen since mark; -1 on timeout; -2 if a stop needle came first."""
        deadline = time.monotonic() + timeout
        while True:
            text = self.clean_since(mark)
            hits = [(text.find(n), i) for i, n in enumerate(needles) if n in text]
            stop = min((text.find(s) for s in stops if s and s in text), default=-1)
            if hits and (stop < 0 or min(hits)[0] < stop):
                return min(hits)[1]
            if stop >= 0:
                return -2
            if self.err:
                raise SystemExit("serial port failed: %s" % self.err)
            left = deadline - time.monotonic()
            if left <= 0:
                return -1
            with self.cv:
                self.cv.wait(min(left, 0.05))

    def wait_prompt(self, mark, timeout, quiet=0.3):
        """True once the output since mark ends with the prompt and the line has been quiet."""
        deadline = time.monotonic() + timeout
        last_len, last_change = -1, time.monotonic()
        while True:
            n = self.mark()
            if n != last_len:
                last_len, last_change = n, time.monotonic()
            if n > mark and self.since(mark).endswith(PROMPT) and time.monotonic() - last_change >= quiet:
                return True
            if time.monotonic() > deadline:
                return False
            time.sleep(0.02)

    def wait_quiet(self, quiet, timeout):
        """True once no byte arrived for `quiet` seconds; False when `timeout` passed first."""
        deadline = time.monotonic() + timeout
        last_len, last_change = self.mark(), time.monotonic()
        while True:
            n = self.mark()
            if n != last_len:
                last_len, last_change = n, time.monotonic()
            if time.monotonic() - last_change >= quiet:
                return True
            if self.err:
                raise SystemExit("serial port failed: %s" % self.err)
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            with self.cv:
                self.cv.wait(min(left, 0.05))


def open_console(args, tag, secrets=()):
    logger = Logger(args.out, tag, secrets)
    logger.note("opening %s at %d 8N1, DTR/RTS de-asserted, logging to %s" % (args.port, args.baud, logger.txt_path))
    console = Console(SerialTransport(args.port, args.baud), logger)
    console.opened = time.monotonic()              # for settle(): the serial SysRq window runs from here
    return console, logger


# --------------------------------------------------------------------------- enter

def read_password(path):
    return Path(path).read_bytes().strip(b"\r\n")


def do_enter(console, log, password, wait, resume=False, after_reboot=False):
    """The three key presses. Returns True at the "=> " prompt, False after an explanation.
    With resume=True U-Boot was put into boot mode already (serial-boot-enter.py --uboot-test saw
    "cspboot:1442"): the password prompt that follows has no timeout, so this step may come a
    minute later. Nothing is sent to the boot window then."""
    mark = console.mark()
    skip_password = False
    if resume:
        # An empty line only flushes stray input at the password prompt, and it stops the
        # autoboot countdown if U-Boot is already past the password (its flag word is 0).
        log.note("resuming in boot mode: sending an empty line")
        console.send(b"\r", "empty line (flushes stray input)")
        r = console.wait_for([PASS_PROMPT], mark, 4.0, stops=(MAIN_LOOP, AUTOBOOT, PROMPT, BOOTING))
        text = console.since(mark)
        if r == -1:
            log.note("neither the password prompt nor the autoboot line answered - is U-Boot in boot mode? "
                     "(serial-boot-enter.py --uboot-test has to see cspboot:1442 first)")
            return False
        if r == -2:
            if BOOTING in text:
                log.note("U-Boot is already booting the selected image - power-cycle the router and run 'enter'")
                return False
            if PROMPT in text and AUTOBOOT not in text:
                log.note("U-Boot is already at its shell prompt - nothing to do")
                return True
            skip_password = True                  # boot mode without a password prompt
    else:
        mark = console.mark()
        log.note("waiting up to %d s for %s" % (wait, "U-Boot's boot-mode banner after the restart" if after_reboot
                                                  else "the power-on banner - power-cycle the router now"))
        r = console.wait_for([BANNER, PASS_PROMPT], mark, wait, stops=(BOOTING, PROMPT))
        if r == -1:
            log.note("no banner seen - check the cable (TX/RX swapped is the usual cause), the baud rate and the power")
            return False
        if r == -2:
            if PROMPT in console.since(mark):
                log.note("U-Boot is already at its shell prompt - nothing to do")
                return True
            log.note("U-Boot is already past the boot-mode window - power-cycle the router and run 'enter' again")
            return False
        if r == 1:
            log.note("U-Boot is already asking for the boot-mode password")
        else:
            mark = console.mark()
            console.send(b"1", "'1' (boot-mode key)")
            deadline = time.monotonic() + 5.0
            while True:
                r = console.wait_for([ENTERING], mark, 0.25, stops=(BOOTING,))
                if r == 0:
                    break
                if r == -2:
                    log.note("U-Boot started booting the selected image - power-cycle the router and run 'enter' again")
                    return False
                if time.monotonic() > deadline:
                    log.note("the 3 s window closed without a reaction to '1' - power-cycle the router and run 'enter' again")
                    return False
                console.send(b"1", "'1' (again, still inside the window)")

    if not skip_password:
        if password is None:
            log.note("no password file - type the boot-mode password here (it is not echoed and never logged)")
            try:
                typed = getpass.getpass("boot-mode password: ")
            except (EOFError, KeyboardInterrupt):
                typed = ""
            if not typed:
                log.note("no password given - finish by hand: type it on the router console, then press a key during the autoboot countdown")
                return False
            password = typed.encode("latin-1")
            log.add_secret(password)                  # the raw log masks a typed password like a stored one
        if len(password) > 16:
            log.note("the password is longer than 16 characters, which U-Boot refuses")
            return False

        if r != 1:                                     # the prompt line follows "Entering boot mode" at once
            r = console.wait_for([PASS_PROMPT], mark, 5.0)
            if r == -1:
                log.note("the password prompt did not appear")
                return False
        time.sleep(0.6)                                # let stray characters from the boot window drain
        mark = console.mark()
        console.send(b"\r", "empty line (flushes stray input)")

        accepted = False
        for attempt in range(1, 6):
            r = console.wait_for([PASS_PROMPT], mark, 4.0, stops=(MAIN_LOOP, BOOTING))
            if r == -2:
                accepted = True                        # cannot happen with a password set, but be exact
                break
            if r == -1:
                log.note("U-Boot did not react to the flush line")
                return False
            time.sleep(0.4)
            mark = console.mark()
            console.send(password + b"\r", "boot-mode password (%d characters)" % len(password))
            r = console.wait_for(list(PASS_COMPLAINT), mark, 3.0, stops=(MAIN_LOOP, BOOTING))
            if r < 0:
                accepted = True                        # no complaint
                break
            text = console.since(mark)
            echoed = text[text.find(PASS_ECHO) + len(PASS_ECHO):].split("\n")[0].rstrip("\r")
            if echoed == password.decode("latin-1"):
                log.note("U-Boot refused the password - check the stored password with 'verify-password'")
                return False
            log.note("stray characters from the boot window were read as part of the password (attempt %d) - retrying" % attempt)
            time.sleep(0.8)
        if not accepted:
            log.note("the password was not accepted after 5 attempts")
            return False
        log.note("password accepted")

    # "Hit 1 to upgrade software version" and the autoboot line may already be in the buffer,
    # so search from the mark taken before the password was sent.
    r = console.wait_for([AUTOBOOT], mark, 8.0, stops=(BOOTING,))
    if r != 0:
        log.note("the autoboot countdown did not appear")
        return False
    # The key is only sent once the countdown line is on screen, so nothing before the countdown can
    # consume it. It is repeated in case one is lost on the wire: at the prompt a Return is just an
    # empty line. (Before the countdown U-Boot reads nothing from the serial line: the only key it
    # looks at there is the GPIO "restore" key - uboot-re\bootmode.c, FUN_47f110e0 / FUN_47f2f174.)
    deadline = time.monotonic() + 8.0
    while True:
        mark = console.mark()
        console.send(b"\r", "interrupt key (stops the autoboot countdown)")
        r = console.wait_for([PROMPT], mark, 0.5, stops=(BOOTING,))
        if r == 0:
            break
        if r == -2:
            log.note("autoboot was not stopped - U-Boot is booting the selected image; power-cycle and run 'enter' again")
            return False
        if time.monotonic() > deadline:
            log.note("the autoboot countdown did not stop within 8 s - power-cycle and run 'enter' again")
            return False
    log.note("U-Boot shell reached (prompt \"%s\"). Nothing has been changed on the router." % PROMPT)
    return True


# --------------------------------------------------------------------------- run / shell

def command_timeout(cmd, flags, args):
    if "tftp" in flags:
        return args.tftp_timeout
    if flags & {"erase", "flash", "header", "overlay"}:
        return max(args.timeout, 600)
    if "compare" in flags:
        return max(args.timeout, 300)
    return args.timeout


def ram_limit(console, log, args):
    """Where U-Boot's stack starts (bdinfo's 'sp start'): from there up to its code is U-Boot's own. Read
    once per run; 0 when bdinfo does not say."""
    if getattr(args, "sp_start", None) is None:
        mark = console.mark()
        console.send(b"bdinfo\r", "bdinfo")
        if not console.wait_prompt(mark, args.timeout):
            raise SystemExit("no prompt after 'bdinfo' - stopping")
        since = console.since(mark)
        m = re.search(r"sp start\s*=\s*0x([0-9a-fA-F]{8})", since)
        r = re.search(r"relocaddr\s*=\s*0x([0-9a-fA-F]{8})", since)
        args.sp_start = int(m.group(1), 16) if m else 0
        log.note("bdinfo: U-Boot's stack starts at 0x%x, its code at 0x%x%s" % (
            args.sp_start, int(r.group(1), 16) if r else 0, "" if m else " (bdinfo did not say)"))
        if r and int(r.group(1), 16) != UBOOT_RELOCADDR:
            # not the U-Boot of this board as seen on 2026-12-23: where its own area begins is not known
            # here, so nothing large goes into RAM
            raise SystemExit("bdinfo says U-Boot's code is at 0x%s, not 0x%x as on this board on 2026-12-23 - "
                             "nothing was sent" % (r.group(1), UBOOT_RELOCADDR))
        if r and args.sp_start and args.sp_start >= UBOOT_RELOCADDR:
            raise SystemExit("bdinfo: the stack starts at 0x%x, inside or above U-Boot's code at 0x%x - "
                             "a layout this tool does not know; nothing was sent" % (args.sp_start, UBOOT_RELOCADDR))
    return args.sp_start


def check_ram_free(console, log, args, top, what):
    """Refuse a transfer whose last byte would come near U-Boot's stack."""
    sp = ram_limit(console, log, args)
    if not sp or top > sp - RAM_MARGIN:
        raise SystemExit("refused: %s would reach 0x%x, and U-Boot's stack starts at 0x%x - nothing was sent" % (
            what, top, sp))


def check_autostart(console, log, args):
    """tftp boots what it downloaded when the environment says autostart=yes - refuse to go on then."""
    mark = console.mark()
    console.send(b"printenv autostart\r", "printenv autostart")
    if not console.wait_prompt(mark, args.timeout):
        raise SystemExit("no prompt after 'printenv autostart' - stopping")
    if re.search(r"autostart\s*=\s*yes", console.since(mark)):
        raise SystemExit("U-Boot has autostart=yes: tftp would boot what it downloads. No tftp command was sent.")


def boot_verdict(console, mark, timeout):
    """What U-Boot's bootm says about the image it was given: 'ok', 'bad', or None when the
    line did not come within the time."""
    i = console.wait_for(["Verifying Checksum", "Bad Data CRC", "Bad Header Checksum"], mark, timeout)
    if i < 0:
        return None
    if i > 0:
        return "bad"
    after = mark + console.since(mark).find("Verifying Checksum") + len("Verifying Checksum")
    i = console.wait_for(["OK", "Bad Data CRC", "Bad Header Checksum"], after, 5.0)
    return "ok" if i == 0 else "bad" if i > 0 else None


def send_command(console, log, args, cmd, allow_boot, allow_flash):
    """Check, send, wait for the prompt. Returns the mark before the output, or None if refused.
    Raises SystemExit when the device stops answering."""
    ok, reason, flags = check_line(cmd, allow_boot, allow_flash, getattr(args, "allow_erase", False),
                                   getattr(args, "allow_header", False), getattr(args, "allow_overlay", False))
    if not ok:
        log.note("NOT SENT '%s': %s" % (cmd, reason))
        return None
    if "tftp" in flags:
        check_autostart(console, log, args)
        if (args.expect_tftp_size or 0) >= RAM_CHECK_FROM:
            check_ram_free(console, log, args, LOADADDR + args.expect_tftp_size,
                            "a download of %d bytes at 0x%x" % (args.expect_tftp_size, LOADADDR))
    # every read from flash into RAM - the kernel area before the trial boot (to 0x42000000) no less than a written
    # area read back (to 0x44000000): its last byte has to stay clear of U-Boot's stack, like a download
    words = cmd.split()
    if len(words) == 5 and [w.lower() for w in words[:2]] == ["nand", "read"] \
            and _num(words[2]) in (LOADADDR, READBACK) and _num(words[4]):
        what = ("a read-back of %s bytes at 0x%x" if _num(words[2]) == READBACK else "a read of %s bytes at 0x%x") \
            % (words[4], _num(words[2]))
        check_ram_free(console, log, args, _num(words[2]) + _num(words[4]), what)
    mark = console.mark()
    console.send(cmd.encode("latin-1") + b"\r", cmd)
    if "boot" in flags:
        if cmd.split()[0].lower() in ("bootm", "bootz", "bootk"):
            verdict = boot_verdict(console, mark, args.tftp_timeout if cmd.split()[0].lower() == "bootk" else 8.0)
            if verdict == "ok":
                log.note("U-Boot checked the image: Verifying Checksum ... OK")
            elif verdict == "bad":
                raise SystemExit("U-Boot rejected the image (Bad Data CRC / Bad Header Checksum) - nothing was "
                                 "booted; download again")
            else:
                log.note("no 'Verifying Checksum' line seen from U-Boot - it did not get as far as checking "
                         "the image; read the log above")
        time.sleep(1.0)
        log.note("'%s' was sent - U-Boot is handing over; this session keeps logging" % cmd)
        return mark
    if not console.wait_prompt(mark, command_timeout(cmd, flags, args)):
        raise SystemExit("no prompt within %d s after '%s' - stopping here, nothing else will be sent" % (
            command_timeout(cmd, flags, args), cmd))
    text = console.since(mark)
    if "tftp" in flags:
        # Without this line the download did not take place and RAM holds whatever was there before;
        # a later bootm would boot that. Never go on from here, expected size given or not.
        m = re.search(r"Bytes transferred = (\d+)", text)
        if not m:
            raise SystemExit("no 'Bytes transferred' line after the tftp command - the download did not take "
                             "place (cable, ping, TFTP server, file name?); nothing else will be sent")
        if args.expect_tftp_size and int(m.group(1)) != args.expect_tftp_size:
            raise SystemExit("tftp transferred %s bytes, expected %d - stopping" % (m.group(1), args.expect_tftp_size))
    if "ping" in flags:
        # Without an answer no packet reaches the PC, and the tftp of the script would retry for minutes
        # (15:37 on 2026-12-22: only Ctrl+C ended that loop).
        if "is alive" not in text or "ping failed" in text:
            raise SystemExit("ping was not answered ('%s' did not report the host alive) - nothing else will be sent "
                             "(cable, router port, PC address, firewall?)" % cmd)
    if flags & {"flash", "header", "erase", "overlay"}:
        # what U-Boot prints when a NAND erase or write did not do what was asked (its own strings, uboot-strings.txt):
        # '... failed', 'Attempt to ...', 'outside the flash area', and every line about a bad block - also the ones
        # it prints when a write goes past one ('Skipping bad block', 'Skip bad block', 'skip bad block'), because
        # what follows a skipped block is shifted and the slot's fixed layout would not hold
        problem = re.search(r"failed|Attempt to|outside the flash area|[Bb]ad block|MTD Erase failure|"
                            r"ERROR|[Ee]rror|Warning:|break, offset|flash_size is zero", text)
        if problem:
            raise SystemExit("U-Boot reported a problem with '%s' (its output says '%s') - read the log above; "
                             "nothing else will be sent" % (cmd, problem.group(0)))
        # and the end has to be said: U-Boot ends an erase or a write with OK ("ERROR" when it failed,
        # which the line above already caught)
        if not re.search(r"(?m)OK\s*$", text):
            raise SystemExit("U-Boot did not end '%s' with OK - read the log above; nothing else will be sent"
                             % cmd)
    if "compare" in flags:
        # 'Total of %ld byte(s) were the same', after one line per difference ('... != ...')
        m = re.search(r"Total of (\d+) \w+\(s\) were the same", text)
        want = _num(cmd.split()[-1])
        if "!=" in text or not m or want is None or int(m.group(1)) != want:
            raise SystemExit("the comparison did not cover the whole range, or found a difference - read the "
                             "log above; nothing else will be sent")
        log.note("U-Boot compared all %d bytes: the same" % want)
    if "badblocks" in flags:
        # 'Device 0 bad blocks:' and then one offset per line; a write would skip such a block and shift
        # everything behind it, so the slot's fixed layout (rootfs at +0x340000, header at +0x1520000) would not hold
        if re.search(r"(?m)^\s*[0-9a-fA-F]{8}\s*$", text):
            raise SystemExit("U-Boot lists bad blocks - a write would skip them and shift what follows; nothing else "
                             "will be sent (read the log above)")
    return mark


def script_commands(path):
    for n, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if line:
            yield n, line


def at_prompt(console, timeout=5):
    """Send one empty line and tell whether the U-Boot prompt comes back."""
    mark = console.mark()
    console.send(b"\r", "empty line (sync)")
    return console.wait_prompt(mark, timeout)


def do_run(console, log, args, allow_boot, allow_flash):
    if not at_prompt(console):
        log.note("no U-Boot prompt - run 'enter' first (the router must be at \"%s\")" % PROMPT)
        return False
    checked = list(script_commands(args.script))
    for n, line in checked:
        ok, reason, _ = check_line(line, allow_boot, allow_flash, getattr(args, "allow_erase", False),
                                   getattr(args, "allow_header", False), getattr(args, "allow_overlay", False))
        if not ok:
            log.note("script line %d ('%s') refused: %s - nothing was sent" % (n, line, reason))
            return False
    if not getattr(args, "expect_tftp_size", None) and any(
            "tftp" in check_line(line, True, True, True, True, True)[2] for _, line in checked):
        # the read-back of a written area is compared with what is in the router's RAM, not with the file
        # on this PC: the byte count is the only link between the two (it is in the script's first lines)
        log.note("the script downloads a file and no --expect-tftp-size was given - the download would not be "
                 "checked against the file on this PC; nothing was sent (the byte count is in the script's "
                 "first lines)")
        return False
    then = getattr(args, "then_script", None)
    if then:
        # checked before anything is sent, so a bad follow-up script never gets as far as bootm
        for n, line in script_commands(then):
            ok, reason = check_linux_line(line)
            if not ok:
                log.note("--then-script line %d ('%s') refused: %s - nothing was sent" % (n, line, reason))
                return False
    extras = [name for name, on in (("--allow-erase", getattr(args, "allow_erase", False)),
                                    ("--allow-flash", allow_flash),
                                    ("--allow-header", getattr(args, "allow_header", False)),
                                    ("--allow-overlay", getattr(args, "allow_overlay", False))) if on]
    log.note("running %d command(s) from %s%s" % (
        len(checked), args.script, " (%s active)" % ", ".join(extras) if extras else ""))
    for n, line in checked:
        log.note("line %d" % n)
        mark = send_command(console, log, args, line, allow_boot, allow_flash)
        if "boot" in check_line(line, True, allow_flash, getattr(args, "allow_erase", False),
                                 getattr(args, "allow_header", False), getattr(args, "allow_overlay", False))[2]:
            if then:
                follow = type("Follow", (), {})()
                follow.activate, follow.boot_wait, follow.timeout, follow.script = True, args.boot_wait, args.timeout, then
                follow.selfcheck_wait = getattr(args, "selfcheck_wait", 90)
                follow.port = getattr(args, "port", "COMx")     # for the hint the failure path prints
                follow.since = mark                # taken before bootm went out: the image's line is not missed
                done = do_linux(console, log, follow)
                if done:
                    # stay and log what the image does next
                    after = getattr(args, "after_seconds", 0)
                    if after > 0:
                        log.note("capturing %d s more - Ctrl+C stops" % after)
                        console.thread.join(after)
                        if console.err:              # the module dropped and the reader gave up: the log is short
                            log.note("recording ended early - serial port failed: %s" % console.err)
                            return False
                return done
            break
    log.note("script finished")
    return True


def do_shell(console, log, args, allow_boot, allow_flash):
    log.note("interactive console: lines are checked before they are sent; 'exit' leaves (the router is untouched)")
    if not at_prompt(console):
        log.note("no U-Boot prompt - run 'enter' first (the router must be at \"%s\")" % PROMPT)
        return
    while True:
        try:
            line = input("uart> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if line.lower() in ("exit", "quit", ".q"):
            return
        if not line:
            continue
        try:
            send_command(console, log, args, line, allow_boot, allow_flash)
        except SystemExit as e:
            log.note("stopped: %s" % e)


# --------------------------------------------------------------------------- linux (read-only)

# The image prints "Please press Enter to activate this console." (inittab ::askconsole:), logs
# in as root without a password and shows a shell. The first-boot images carried a dead-man that
# rebooted the box after 900 s (the system image has none); the checks for that window are kept
# here. Every line is checked against a read-only whitelist first: nothing that writes flash, a
# file or a setting is ever sent. A line counts as finished when the sentinel the tool appends
# itself comes back.

LINUX_ASK = "Please press Enter to activate this console"
SELFCHECK_START = "e2628-selfcheck: report 1"
SELFCHECK_REPORT1_DONE = "e2628-selfcheck: report 1 done"
SELFCHECK_END = "e2628-selfcheck: finished"
LINUX_SYNC = "__E2628_SYNC__"
LINUX_DONE = "__E2628_DONE_%d__"
LINUX_AFTER_STATUS = 0.15                         # (s13) the kernel may begin a line right after the prompt
LINUX_LINE_QUIET = 0.5                            # (s13) silence needed before the next line when the kernel printed
LINUX_LINE_QUIET_LIMIT = 60.0                     # (s13, s14) after this the run stops; the next line is not sent
LINUX_SAFE = {"dmesg", "hexdump", "ls", "ps", "uptime", "free", "grep", "head", "tail", "wc", "md5sum",
              "sha256sum", "strings", "cut", "sort", "uniq", "seq", "test", "true", "false", "id", "uname",
              "logread", "ubinfo", "lsmod", "netstat", "sleep", "du", "df", "cat", "devmem", "dd", "ip",
              "ifconfig", "sysctl"}
LINUX_ROOTS = ("/proc/", "/sys/", "/etc/", "/tmp/")
LINUX_RO_DEVICE = r"/dev/mtd\d+ro"
LINUX_SEGMENTS = {"|", ";", "&&", "||"}
# commands that, given no file to read, read their standard input instead
LINUX_STDIN = {"cat", "grep", "head", "tail", "wc", "sort", "uniq", "cut", "strings", "md5sum", "sha256sum"}
LINUX_BAD_OPTIONS = {"dmesg": {"-c", "-C"}, "logread": {"-f", "-F"}, "sort": {"-o", "--output"},
                     "tail": {"-f", "-F"}}
# commands whose positional words decide what they do: no options at all, or only these
LINUX_OPTIONS = {"devmem": set(), "ip": set(), "dmesg": set(), "cat": set(), "logread": set(),
                 "ifconfig": {"-a"}, "sysctl": {"-a", "-n"}}
LINUX_FW_DIR = "/lib/firmware/"                  # (s15) a file there: only as an operand of sha256sum / md5sum
LINUX_FW_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.(bin|db)"   # what --allow-fw-hash may name
LINUX_IW_NAME = r"[A-Za-z][A-Za-z0-9_.-]{0,31}"   # (s15) a phy name (phy0) or an interface name (wlan0, wlan0-1)
LINUX_IW_MAC = r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"


def linux_path_ok(path, modules=()):
    """A file the image may read from: proc, sysfs, config, the ramfs, a read-only MTD node - or a
    module file this run was allowed to load (so that the script can hash it first)."""
    if re.search(r"(^|/)\.\.(/|$)", path):
        return False
    if path.startswith("/dev/"):
        return re.fullmatch(LINUX_RO_DEVICE, path) is not None
    return path.startswith(LINUX_ROOTS) or path in modules


def iw_read_only(words):
    """(s15) The forms of 'iw' that only read: what a phy can do, the interfaces, the regulatory domain,
    who is connected. scan (probe requests go out), connect, disconnect, set, add, del and everything
    else that changes stay refused - so the list is closed, not open."""
    def one(text):
        return re.fullmatch(LINUX_IW_NAME, text) is not None

    if words in (["list"], ["reg", "get"], ["phy"], ["dev"]):
        return True
    if len(words) >= 2 and words[0] == "phy" and one(words[1]) and words[2:] in ([], ["info"], ["channels"]):
        return True
    if len(words) >= 2 and words[0] == "dev" and one(words[1]):
        rest = words[2:]
        if rest in ([], ["info"], ["link"], ["survey"], ["survey", "dump"], ["station", "dump"]):
            return True
        if len(rest) == 2 and rest[0] == "get" and re.fullmatch(r"[a-z_]{1,32}", rest[1]):
            return True
        if len(rest) == 3 and rest[0] == "station" and rest[1] == "get" and re.fullmatch(LINUX_IW_MAC, rest[2]):
            return True
    return False


def check_linux_command(tokens, modules=(), fwfiles=()):
    """Check one Linux shell command (already split into words). Returns (ok, reason). `modules`:
    the module files --allow-insmod allowed (insmod of them, and reads of them); `fwfiles` (s15):
    files under /lib/firmware named with --allow-fw-hash - only as operands of sha256sum / md5sum."""
    if not tokens:
        return False, "empty command"
    name, args = tokens[0], tokens[1:]
    for a in args:
        if a.startswith("-"):
            continue
        if a.startswith("/") and not linux_path_ok(a, modules) and a not in fwfiles:
            return False, "'%s' is not a file this tool may read" % a
        if a.startswith((".", "~")):
            return False, "relative paths are not allowed ('%s')" % a
    if name == "timeout":                          # timeout <seconds> <command...>
        if len(args) >= 2 and DEC.fullmatch(args[0]):
            return check_linux_command(args[1:], modules, fwfiles)
        return False, "usage: timeout <seconds> <command>"
    if any(a in fwfiles for a in args) and (
            name not in ("sha256sum", "md5sum") or any(not (a in fwfiles or a.startswith("-")) for a in args)):
        # (s15) the calibration file is this unit's own and the firmware is proprietary: a hash says enough
        return False, "a file under /lib/firmware is allowed only as an operand of sha256sum or md5sum (--allow-fw-hash)"
    allowed_options = LINUX_OPTIONS.get(name)
    if allowed_options is not None:
        # e.g. busybox devmem takes "ADDRESS [WIDTH [VALUE]]": an option in front could shift the words
        stray = [a for a in args if a.startswith("-") and a not in allowed_options]
        if stray:
            return False, "'%s' takes no such option ('%s')%s" % (
                name, stray[0], " - allowed: " + " ".join(sorted(allowed_options)) if allowed_options else "")
    if name == "cat" and not any(a.startswith("/") for a in args):
        return False, "cat needs a file"
    if name == "dropbearkey":                      # the public part of a host key only: dropbearkey -y -f <host key>
        # (2026-12-26 10:30) the host key check of the way back (scripts/2h) reads the key over the console; this
        # image family keeps its keys as /etc/dropbear/dropbear_<type>_host_key without a .pub file. Without -y
        # dropbearkey makes a NEW key and writes it to -f: so -y must be there, and nothing else but -f and the file.
        # (10:54, review 42's interim note) in exactly this order: `-y <file> -f` is refused as well
        if args[:2] == ["-y", "-f"] and len(args) == 3 and re.fullmatch(r"/etc/dropbear/dropbear_[a-z0-9]+_host_key", args[2]):
            return True, "dropbearkey -y -f <host key file> (reads it, prints its public part)"
        return False, "'dropbearkey' is allowed only as: dropbearkey -y -f /etc/dropbear/dropbear_<type>_host_key"
    if name == "iw":                               # (s15) only the forms that read
        return (True, "iw (read-only)") if iw_read_only(args) else (
            False, "'iw' is allowed only to read: list | reg get | phy [PHY [info|channels]] | dev [IFACE [info|link|"
                   "survey dump|station dump|station get <mac>|get <name>]]")
    if name == "iwinfo":                           # (s15) the listing, or one interface's info
        if not args or (re.fullmatch(LINUX_IW_NAME, args[0]) and args[1:] in ([], ["info"])):
            return True, "iwinfo (read-only)"
        return False, "'iwinfo' is allowed only as: iwinfo [IFACE [info]]"
    if name == "insmod":                           # insmod <module file>: only one --allow-insmod named, alone
        if len(args) == 1 and args[0] in modules:
            return True, "insmod of a module allowed with --allow-insmod"
        return False, "only 'insmod <file>' of a module given with --allow-insmod is allowed"
    if name == "devmem":                           # devmem <address> [width] reads; a third word writes
        words = [a for a in args if not a.startswith("-")]
        width = words[1] if len(words) == 2 else None
        # a width is a number of bits or busybox's letter for it (b/h/w/l); a third word would be the value to write
        if 1 <= len(words) <= 2 and _num(words[0]) is not None and (
                width is None or width in ("b", "h", "w", "l", "8", "16", "32", "64", "128")):
            return True, "devmem read"
        return False, "only 'devmem <address> [width]' (a read) is allowed"
    if name == "dd":                               # 'of=' writes; the rest only shapes the read
        if any(a.startswith("of=") for a in args) or not any(a.startswith("if=") for a in args):
            return False, "'dd' is allowed only as a read: dd if=<file> [bs=] [count=] [skip=]"
        if not all(re.fullmatch(r"(if|bs|count|skip)=\S+", a) for a in args):
            return False, "'dd': only if=, bs=, count= and skip= are allowed"
        return (True, "dd read") if linux_path_ok(args[0][3:], modules) else (False, "'%s' is not a file this tool may read" % args[0][3:])
    if name == "ip":
        words = [a for a in args if not a.startswith("-")]
        if words and words[0] in {"addr", "address", "a", "link", "l", "route", "r"} \
                and all(w in {"addr", "address", "a", "link", "l", "route", "r", "show"} for w in words):
            return True, "ip show"
        return False, "'ip' is allowed only as: ip addr|link|route [show]"
    if name == "ifconfig":
        if len([a for a in args if not a.startswith("-")]) <= 1 and "=" not in " ".join(args):
            return True, "ifconfig show"
        return False, "'ifconfig' is allowed only to show"
    if name == "sysctl":
        if all(a in ("-a", "-n", "-e", "-A") for a in args if a.startswith("-")) and not any("=" in a for a in args):
            return True, "sysctl read"
        return False, "'sysctl' is allowed only to read (-a, -n)"
    if name == "sleep":
        return (True, "sleep") if len(args) == 1 and DEC.fullmatch(args[0]) else (False, "usage: sleep <seconds>")
    if name in LINUX_SAFE:
        bad = LINUX_BAD_OPTIONS.get(name, set()) & set(args)
        if bad:
            return False, "'%s %s' is not read-only" % (name, " ".join(sorted(bad)))
        return True, "%s (read-only)" % name
    return False, "'%s' is not on the Linux read-only whitelist" % name


def allowed_modules(args):
    """The module files --allow-insmod names: plain paths under /lib ending in .ko, nothing else."""
    out = []
    for m in getattr(args, "allow_insmod", None) or ():
        if not re.fullmatch(r"/lib/[A-Za-z0-9_./-]+\.ko", m) or ".." in m.split("/"):
            raise SystemExit("--allow-insmod: '%s' is not a module file under /lib (like /lib/iwlwav/mtlk.ko)" % m)
        out.append(m)
    return tuple(out)


def allowed_fw_files(args):
    """(s15) The files under /lib/firmware --allow-fw-hash names: plain file names; hashed, never read."""
    out = []
    for f in getattr(args, "allow_fw_hash", None) or ():
        if not re.fullmatch(LINUX_FW_NAME, f):
            raise SystemExit("--allow-fw-hash: '%s' is not a file name under /lib/firmware (like PSD0.bin)" % f)
        out.append(LINUX_FW_DIR + f)
    return tuple(out)


def check_linux_line(line, modules=(), fwfiles=()):
    """Check a whole shell line: segments separated by | ; && || are each checked. Returns
    (ok, reason). `modules`, `fwfiles`: see check_linux_command."""
    if re.search(r"[\\$`<>]", line):
        return False, "no redirection, substitution or continuation characters"
    try:
        # quotes stay on the words, so a quoted 'a|b' pattern is a word and a bare | is a
        # separator, even when it touches the word in front of it (name; ls)
        lex = shlex.shlex(line, posix=False, punctuation_chars="|;&")
        lex.whitespace_split = True
        lex.commenters = ""
        tokens = list(lex)
    except ValueError as e:
        return False, "cannot parse: %s" % e
    segment, segments, seps = [], [], []
    for t in tokens:
        if t in LINUX_SEGMENTS:
            segments.append(segment)
            seps.append(t)
            segment = []
        elif t[0] in "'\"":
            if len(t) < 2 or t[-1] != t[0]:
                return False, "quote does not close ('%s')" % t
            segment.append(t[1:-1])
        elif any(c in t for c in "&|;(){}"):
            return False, "separators are | ; && || only ('%s')" % t
        else:
            segment.append(t)
    segments.append(segment)
    if any(not s for s in segments):
        return False, "empty command between separators"
    for i, s in enumerate(segments):
        name = s[0]
        operands = [a for a in s[1:] if a.startswith("/")]
        fed = i > 0 and seps[i - 1] == "|"          # a pipe in front feeds this command
        # without a file and without a pipe in front, one of these reads the console itself and
        # swallows everything sent after it
        if name in LINUX_STDIN and not operands and not fed:
            return False, "'%s' without a file would read the console" % name
        if name == "timeout" and len(s) >= 3 and s[2] in LINUX_STDIN and not operands and not fed:
            return False, "'%s' without a file would read the console" % s[2]
        ok, reason = check_linux_command(s, modules, fwfiles)
        if not ok:
            return False, reason
    return True, "ok"


def linux_sync(console, log, attempts=5, timeout=5.0):
    """Make sure a shell is reading the console: 'echo <token>' until the token comes back as
    a line of its own (the echo of the command has a quote in front of it)."""
    for _ in range(attempts):
        mark = console.mark()
        console.send(('echo "%s"\r' % LINUX_SYNC).encode(), "echo (sync)")
        if console.wait_for(["\r\n%s\r" % LINUX_SYNC, "\n%s\n" % LINUX_SYNC], mark, timeout) >= 0:
            return True
    return False


def settle(console, log, seconds):
    """Wait out the kernel's serial SysRq window after the port was opened: a BREAK on the receive line
    when a module reconnects arms it for 5 s, and the next letter is a command ('e' of our first 'echo'
    would be SIGTERM). Enter and space only print the help."""
    left = seconds - (time.monotonic() - getattr(console, "opened", 0.0))
    if left > 0:
        log.note("waiting %.0f s before the first key goes out: the serial SysRq window after the port was "
                 "opened" % left)
        time.sleep(left)


def linux_wait_done(console, mark, tag, timeout):
    """The exit status once the shell printed '<tag>:<status>' since mark; None on timeout.
    The echo of the command line carries '<tag>:$?' without digits, so it does not match."""
    pattern = re.compile(re.escape(tag) + r":(\d+)")
    deadline = time.monotonic() + timeout
    while True:
        m = pattern.search(console.clean_since(mark))
        if m:
            return m.group(1)
        if console.err:
            raise SystemExit("serial port failed: %s" % console.err)
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        time.sleep(min(left, 0.05))


def do_linux(console, log, args):
    """Activate the console if asked, sync, then run a checked script - read-only, unless the command
    line allowed insmod of named modules. Returns True when every line finished."""
    mark = getattr(args, "since", None)            # a caller that sent bootm already holds a mark
    if mark is None:
        mark = console.mark()
    if args.activate:
        log.note("waiting up to %d s for the image's '%s'" % (args.boot_wait, LINUX_ASK))
        if console.wait_for([LINUX_ASK], mark, args.boot_wait) < 0:
            log.note("the image did not ask for Enter - nothing was sent")
            return False
        # The boot-time self-check of image 20261222e starts only after the one-shot script (S01) is
        # done, so its first report comes after this prompt line (askfirst prints the prompt while
        # S01 still runs). Enter waits for the end of that report, "report 1 done": nothing of ours
        # then falls into it. The second report follows WAIT seconds later and is printed only while
        # no shell has answered - it is what shows the keys that arrived in between, so it is not
        # waited for here. An image without the self-check costs this wait once.
        selfcheck_wait = getattr(args, "selfcheck_wait", 90)
        if selfcheck_wait > 0:
            if console.wait_for([SELFCHECK_START], mark, selfcheck_wait) == 0:
                log.note("the image's boot-time self-check is running: waiting up to %g s for the end of its first "
                         "report" % selfcheck_wait)
                if console.wait_for([SELFCHECK_REPORT1_DONE], mark, selfcheck_wait) < 0:
                    log.note("the first report did not end within %g s - going on all the same" % selfcheck_wait)
            else:
                log.note("no boot-time self-check seen within %g s of the prompt line - going on" % selfcheck_wait)
        # A line of ours landing inside a line that starts with a kernel timestamp would be dropped
        # together with that line by without_kernel_messages(), so the console has to be quiet
        # before the first byte goes out.
        quiet = getattr(args, "activate_quiet", 2.0)
        if not console.wait_quiet(quiet, args.boot_wait):
            log.note("the console kept printing for %d s; going on all the same" % args.boot_wait)
        # CR and LF: askfirst returns on a line feed, and the kernel's translation of a lone CR was never
        # verified on hardware (the image hung before Enter on 2026-12-22)
        console.send(b"\r\n", "Enter (activate the console): CR and LF")
        time.sleep(1.0)
    else:
        settle(console, log, SYSRQ_WINDOW)         # the first key of the sync line is a letter
    if not linux_sync(console, log, getattr(args, "sync_attempts", 5), getattr(args, "sync_timeout", 5.0)):
        log.note("no shell answered - nothing of the script was sent")
        # Stay for the rest of the self-check: when nothing answers, its second report is the only
        # evidence of whether the keys just sent reached the UART at all.
        selfcheck_wait = getattr(args, "selfcheck_wait", 90)
        if selfcheck_wait > 0 and SELFCHECK_START in console.clean_since(mark):
            log.note("staying up to %g s for the self-check's last line" % selfcheck_wait)
            console.wait_for([SELFCHECK_END], mark, selfcheck_wait)
        log.note("recording ends here; to keep recording (the first-boot images reboot by themselves about "
                 "900 s after boot) start 'capture --port %s --seconds 960' now" % getattr(args, "port", "COMx"))
        return False
    modules = allowed_modules(args)               # what --allow-insmod allows; nothing for a --then-script
    fwfiles = allowed_fw_files(args)              # (s15) what --allow-fw-hash allows to hash
    checked = list(script_commands(args.script))
    for n, line in checked:
        ok, reason = check_linux_line(line, modules, fwfiles)
        if not ok:
            log.note("script line %d ('%s') refused: %s - nothing was sent" % (n, line, reason))
            return False
    loads = sum(1 for _, line in checked if re.search(r"(^|[|;])\s*insmod\s", line))
    log.note("running %d %scommand(s) from %s%s" % (
        len(checked), "" if loads else "read-only ", args.script,
        " (%d insmod of a module allowed with --allow-insmod)" % loads if loads else ""))
    for n, line in checked:
        mark = console.mark()
        tag = LINUX_DONE % n
        console.send(('%s; echo "%s:$?"\r' % (line, tag)).encode(), line)
        status = linux_wait_done(console, mark, tag, args.timeout)
        if status is None:
            raise SystemExit("no completion within %d s after '%s' - stopping here, nothing else will be sent; start "
                             "'capture --port %s --seconds 960' to keep recording" % (
                                 args.timeout, line, getattr(args, "port", "COMx")))
        log.note("line %d finished with status %s" % (n, status))
        # (s13, 2026-12-23 22:46) The shell printed the status of the insmod line while the kernel's console was
        # still writing 90 lines of the driver (the console writes with interrupts off): the characters of
        # the next line were lost on their way in, and the shell was left with a line that had no end.
        # When the kernel printed since this line went out, the console has to be quiet first.
        time.sleep(LINUX_AFTER_STATUS)
        if KERNEL_MESSAGE.search(console.since(mark)):
            limit = getattr(args, "line_quiet_limit", LINUX_LINE_QUIET_LIMIT)
            if not console.wait_quiet(LINUX_LINE_QUIET, limit):
                # (s14, 2026-12-24, review 17) A line typed now is lost for certain and the shell may be left
                # with half of it (2026-12-23 22:46); nothing of the rest of the script is sent.
                raise SystemExit("the console kept printing for %g s after line %d - stopping here, nothing else will "
                                 "be sent; when it is quiet again start with 2e-console-alive.txt, then the state "
                                 "scripts; 'capture --port %s --seconds 960' keeps recording" % (
                                     limit, n, getattr(args, "port", "COMx")))
    log.note("script finished")
    return True


def do_reboot_enter(console, log, args, password):
    """From a shell of the running image: 'reboot', then the key presses into U-Boot (do_enter).
    E2628-R11: at that point slot B holds the system without its version header, and the vendor
    firmware - the next start otherwise - rebuilds slot B about 30 s after its own boot, so the
    window must not be missed. Seen on the board on 2026-12-22 22:42: the banner came 1.5 s after
    'reboot: Restarting system'. Returns True at the "=> " prompt."""
    if not args.allow_boot:
        log.note("'reboot' restarts the router - it needs --allow-boot; nothing was sent")
        return False
    settle(console, log, SYSRQ_WINDOW)             # the first key is the Enter of the line below
    # (2026-12-26 04:12, review 38) This U-Boot has an 'echo' command too (command table entry 15), so with
    # the router at U-Boot's prompt ALREADY - a run that stopped in its stage 2b, 2c or 3, or the window
    # catcher - the sync line would be answered by U-Boot and 'reboot' typed into it (no command of that
    # name there: harmless, but nothing should be sent). One empty line tells the two shells apart; at a
    # Linux shell it only prints a prompt.
    if at_prompt(console, 3):
        log.note("U-Boot's prompt answered the empty line - the router is at U-Boot's prompt already; nothing was "
                 "sent (a stopped Part B is continued with --from-stage 2 or 3 --at-uboot)")
        return False
    if not linux_sync(console, log, getattr(args, "sync_attempts", 5), getattr(args, "sync_timeout", 5.0)):
        log.note("no shell answered - nothing was sent")
        return False
    console.send(b"reboot\r", "reboot")
    log.note("'reboot' sent")
    done = do_enter(console, log, password, args.wait, after_reboot=True)
    if not done:
        log.note("if U-Boot went on to boot the vendor firmware: it rebuilds slot B about 30 s after its "
                 "boot - write it again (30-write-slotb-body.txt) after the next entry")
    return done


# --------------------------------------------------------------------------- tftp

class TftpServer:
    """RFC 1350 read-only server: RRQ only, octet mode, files directly inside root."""

    def __init__(self, root, bind, port=69, blksize_max=1428, tries=20):
        self.root, self.bind, self.port = Path(root).resolve(), bind, port
        self.blksize_max = blksize_max
        self.tries = max(1, int(tries))        # silent rounds (a second each) before a transfer is given up
        self.sock = None
        self.stop = threading.Event()

    def resolve(self, name):
        if not name or name.startswith(b"/") or b"\\" in name or b":" in name:
            return None
        parts = name.split(b"/")
        if any(p in (b"..", b"") for p in parts):
            return None
        path = self.root.joinpath(*[p.decode("utf-8", "replace") for p in parts])
        try:
            inside = path.resolve().is_relative_to(self.root)
        except (OSError, ValueError):
            return None
        return path if inside and path.is_file() else None

    def serve_forever(self, log):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind, self.port))
        self.sock.settimeout(0.5)
        log("tftp: serving %s read-only on %s:%d (UDP). Allow it in the Windows Firewall prompt." % (
            self.root, self.bind, self.port))
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 4:
                continue
            op = struct.unpack("!H", data[:2])[0]
            if op == 1:                                  # RRQ
                threading.Thread(target=self.transfer, args=(data, addr, log), daemon=True).start()
            elif op == 2:                                # WRQ: never
                self.reply_error(addr, 4, "read-only server", log)
        self.sock.close()

    @staticmethod
    def reply_error(addr, code, msg, log):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(struct.pack("!HH", 5, code) + msg.encode() + b"\0", addr)
        s.close()
        log("tftp: refused %s:%d - error %d %s" % (addr[0], addr[1], code, msg))

    def transfer(self, req, addr, log):
        fields = req[2:].split(b"\0")
        name = fields[0]
        mode = fields[1].lower() if len(fields) > 1 else b""
        opts = {fields[i].lower(): fields[i + 1] for i in range(2, len(fields) - 1, 2)}
        path = self.resolve(name)
        if path is None or mode not in (b"octet", b"binary"):
            self.reply_error(addr, 4, "access violation", log)
            return
        data = path.read_bytes()
        blksize, oack = 512, {}
        if b"tsize" in opts:
            oack[b"tsize"] = str(len(data)).encode()
        if b"blksize" in opts and 8 <= int(opts[b"blksize"] or 0) <= self.blksize_max:
            blksize = int(opts[b"blksize"])
            oack[b"blksize"] = str(blksize).encode()

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.bind, 0))
        s.settimeout(1.0)
        try:
            if oack:
                s.sendto(struct.pack("!H", 6) + b"".join(k + b"\0" + v + b"\0" for k, v in oack.items()), addr)
                if self.await_ack(s, addr) != 0:
                    return
            total, block = 0, 0
            while True:
                chunk = data[total:total + blksize]
                total += len(chunk)
                block = block % 65535 + 1
                silent = sends = 0
                while True:
                    s.sendto(struct.pack("!HH", 3, block) + chunk, addr)
                    sends += 1
                    got = self.await_ack(s, addr)
                    if got == block:
                        break
                    if got is None:
                        # A second without a packet from the client. U-Boot waits seconds for a block that was
                        # lost on the way, then sends its last ACK again; a server that gave up here made it
                        # start the whole download again (2026-12-23 14:38, 155 s; 18:30 twice in one
                        # transfer). So the block goes out again; the transfer is given up only after `tries`
                        # silent rounds in a row.
                        silent += 1
                        if silent >= self.tries:
                            log("tftp: %s: no ACK for block %d after %d tries, gave up after %d bytes" % (
                                path.name, block, silent, total))
                            return
                    elif got < 0:
                        return
                    else:
                        silent = 0                      # the ACK of another block: the client lost this one
                    if sends >= 8 * self.tries:
                        log("tftp: %s: %d sends of block %d without its ACK, gave up after %d bytes" % (
                            path.name, sends, block, total))
                        return
                if len(chunk) < blksize:
                    break
            log("tftp: sent %s (%d bytes) to %s" % (path.name, total, addr[0]))
        finally:
            s.close()

    @staticmethod
    def await_ack(s, addr):
        """Block number of the next ACK from the client, -1 on a client error, None on timeout."""
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                pkt, peer = s.recvfrom(2048)
            except socket.timeout:
                return None
            except OSError:
                return -1
            if peer[0] != addr[0]:
                continue
            op, val = struct.unpack("!HH", pkt[:4])
            if op == 5:
                return -1
            if op == 4:
                return val
        return None


# --------------------------------------------------------------------------- password

def do_set_password(args):
    a = getpass.getpass("boot-mode password (not echoed): ")
    b = getpass.getpass("again: ")
    if a != b:
        raise SystemExit("the two entries differ - nothing written")
    if not a.isascii() or len(a) > 16:
        raise SystemExit("must be plain ASCII and at most 16 characters - nothing written")
    Path(args.password_file).write_bytes(a.encode("ascii"))
    print("stored in %s (%d characters)" % (args.password_file, len(a)))


def do_verify_password(args):
    image = Path(args.image).read_bytes()
    ptr = struct.unpack_from("<I", image, DIGEST_SLOT - IMAGE_BASE)[0]
    stored = image[ptr - IMAGE_BASE:ptr - IMAGE_BASE + 20]
    password = read_password(args.password_file)
    if hashlib.sha1(password).digest() == stored:
        print("MATCH: the stored password (%d characters) hashes to the digest inside the U-Boot image" % len(password))
        return True
    print("MISMATCH: the stored password does not hash to the digest inside the U-Boot image")
    return False


# --------------------------------------------------------------------------- self-test

class FakeUBoot(threading.Thread):
    """The power-on dialogue and a tiny shell, with a boot window as long as the real 3 s one."""

    def flash_end(self):
        return self.flash_says if self.flash_says is not None else "OK\r\n"

    def __init__(self, password, boot_window=3.0, enter_delay=0.0, ignore_key=False, autoboot_window=1.0,
                 late_stray=False, bad_crc=False, drop_interrupt=0, start_in_boot=False, tftp_fail=False,
                 ping_fail=False, sp_start=0x45F00000, bad_blocks=(), cmp_diff=False, skip_bad=False,
                 flash_says=None, relocaddr=0x4FF83000):
        super().__init__(daemon=True)
        self.sp_start, self.bad_blocks, self.cmp_diff = sp_start, tuple(bad_blocks), cmp_diff
        self.skip_bad = skip_bad                     # a slot write prints what U-Boot says when it skips a bad block
        self.flash_says = flash_says                 # what an erase or a write ends with instead of OK
        self.relocaddr = relocaddr
        self.password, self.boot_window = password, boot_window
        # start_in_boot: somebody else sent the '1' already; U-Boot waits at the password prompt
        self.start_in_boot = start_in_boot
        self.enter_delay, self.ignore_key = enter_delay, ignore_key
        self.late_stray = late_stray
        self.bad_crc = bad_crc
        self.drop_interrupt = drop_interrupt
        self.tftp_fail = tftp_fail
        self.ping_fail = ping_fail
        try:                                   # the canned tftp reply speaks of the image that is really served
            self.tftp_bytes = len((HERE / "tftp-root" / "ramboot.uImage").read_bytes())
        except OSError:
            self.tftp_bytes = 0
        self.password_lines = 0
        self.autoboot_window = autoboot_window
        self.to_dev, self.from_dev = queue.Queue(), queue.Queue()
        self.entered = False
        self.booted = False
        self.commands = []

    def out(self, s):
        self.from_dev.put(s.encode() if isinstance(s, str) else s)

    def getc(self, timeout):
        try:
            return self.to_dev.get(timeout=timeout)
        except queue.Empty:
            return None

    def readline(self, echo):
        line = bytearray()
        while True:
            c = self.getc(15)
            if c is None:
                return None
            for b in c:
                if b == 0x0D:
                    self.out("\r\n")
                    return bytes(line)
                if b == 0x08:
                    if line:
                        line.pop()
                        self.out("\b \b")
                    continue
                line.append(b)
                self.out("*" if echo else chr(b))

    def run(self):
        time.sleep(0.2)
        if self.start_in_boot:
            self.out("cspboot:1442 Entering boot mode ...\r\n")
            self.boot_mode()
            return
        self.out("U-Boot 2013.04 (Apr 02 2023 - 19:16:29)\r\nNAND:  128 MiB\r\nNet:   zxeth0\r\n")
        self.out("*** Press 1 means entering boot mode***\r\n")
        key = None
        deadline = time.monotonic() + self.boot_window
        while time.monotonic() < deadline:
            c = self.getc(0.02)
            if c:
                key = c[:1]
                break
        if key != b"1" or self.ignore_key:
            self.booted = True
            self.out("cspboot:1463 Booting image ...... \r\n")
            return
        time.sleep(self.enter_delay)
        self.out("cspboot:1442 Entering boot mode ...\r\n")
        self.boot_mode()

    def boot_mode(self):
        while True:
            self.out("*** Please input bootmode password: ***\r\n")
            line = self.readline(echo=False)
            if line is None:
                return
            self.password_lines += 1
            if self.late_stray and self.password_lines == 2:
                line = b"1" + line          # a key from the boot window that arrived late
            if line == self.password:
                break
            self.out("cspboot:1455 passwd is error,input passwd = %s\r\n" % line.decode("latin-1"))
        self.out("\nHit 1 to upgrade software version\r\n")
        self.out("Hit any key to stop autoboot:  3 ")
        key = None
        deadline = time.monotonic() + self.autoboot_window
        while time.monotonic() < deadline:
            c = self.getc(0.02)
            if not c:
                continue
            if self.drop_interrupt > 0:        # this many keys are lost on the wire
                self.drop_interrupt -= 1
                continue
            key = c
            break
        if key is None:
            self.booted = True
            self.out("\b\b\b 2 \b\b\b 1 \r\ncspboot:1463 Booting image ...... \r\n")
            return
        self.out("<INTERRUPT>\r\n")
        self.out("=> ")
        self.entered = True
        self.prompt_loop()

    def prompt_loop(self):
        while True:
            line = self.readline(echo=True)
            if line is None:
                return
            cmd = line.decode("latin-1")
            self.commands.append(cmd)
            if cmd == "printenv autostart":
                self.out('## Error: "autostart" not defined\r\n')
            elif cmd == "printenv":
                self.out("bootdelay=3\r\nipaddr=192.168.1.1\r\nserverip=192.168.1.100\r\n")
            elif cmd.startswith("ping"):
                if self.ping_fail:               # the link is down: what U-Boot says after its 10 s ARP wait
                    self.out("Using zxeth0 device\r\nping failed; host 192.168.5.2 is not alive\r\n")
                else:
                    self.out("Using zxeth0 device\r\nhost 192.168.5.2 is alive\r\n")
            elif cmd.startswith("tftp ") and self.tftp_fail:
                # the download did not happen: an error line, and no byte count at all
                self.out("Using zxeth0 device\r\nTFTP from server 192.168.5.2\r\n"
                         "ping failed; host 192.168.5.2 is not alive\r\n")
            elif cmd.startswith("tftp "):
                # the byte count is the size of the file this fake is asked for, when the TFTP root has it
                size = self.tftp_bytes
                try:
                    size = (HERE / "tftp-root" / cmd.split()[-1]).stat().st_size
                except (OSError, IndexError):
                    pass
                self.out("Using zxeth0 device\r\nTFTP from server 192.168.5.2\r\nLoading: ###\r\ndone\r\n"
                         "Bytes transferred = %d (%x hex)\r\n" % (size, size))
            elif cmd == "nand erase 0x3a20000 0x20000":
                self.out("\r\nNAND erase: device 0 offset 0x3a20000, size 0x20000\r\n" + self.flash_end())
            elif cmd.startswith("nand erase 0x3a40000"):
                self.out("\r\nNAND erase: device 0 offset 0x3a40000, size 0x8c0000\r\n"
                         "Erasing at 0x42e0000 -- 100 %% complete.\r\n" + self.flash_end())
            elif cmd.startswith("nand write 0x42000000 0x3a40000"):
                self.out("\r\nNAND write: device 0 offset 0x3a40000, size 0x20000\r\n" + self.flash_end())
            elif cmd.startswith("nand dump"):
                self.out("Page 0x3a20000 dump:\r\n\tff ff ff ff\r\n")
            elif cmd.startswith("bootm"):
                self.out("## Booting kernel from Legacy Image at 42000000 ...\r\n   Image Name:   ARM OpenWrt Linux-6.18.55\r\n"
                         "   Image Type:   ARM Linux Kernel Image (uncompressed)\r\n   Data Size:    2916436 Bytes = 2.8 MiB\r\n"
                         "   Load Address: 40008000\r\n   Entry Point:  40008000\r\n   Verifying Checksum ... ")
                if self.bad_crc:
                    self.out("Bad Data CRC\r\n")
                else:
                    self.out("OK\r\n   Loading Kernel Image ... OK\r\nOK\r\n\r\nStarting kernel ...\r\n\r\n")
                    return
            elif cmd == "bdinfo":
                self.out("arch_number = 0\r\nDRAM bank   = 0\r\n-> start    = 0x40000000\r\n-> size     = 0x10000000\r\n"
                         "relocaddr   = 0x%08X\r\nirq_sp      = 0x%08X\r\nsp start    = 0x%08X\r\n"
                         % (self.relocaddr, self.sp_start - 0x1000, self.sp_start))
            elif cmd == "nand info":
                self.out("\r\nDevice 0: nand0, sector size 128 KiB\r\n  Page size      2048 b\r\n  OOB size         64 b\r\n")
            elif cmd == "nand bad":
                self.out("\r\nDevice 0 bad blocks:\r\n" + "".join("  %08x\r\n" % b for b in self.bad_blocks))
            elif cmd.startswith("nand erase 0x2500000"):
                self.out("\r\nNAND erase: device 0 offset 0x2500000, size 0x1520000\r\n"
                         "Erasing at 0x3a00000 -- 100 %% complete.\r\n" + self.flash_end())
            elif cmd.startswith("nand write 0x42000000 0x2500000"):
                self.out("\r\nNAND write: device 0 offset 0x2500000, size 0x1520000\r\n"
                         + ("Skipping bad block at  0x02540000\r\n" if self.skip_bad else "")
                         + "Writing data at 0x3a00000 -- 100 %% complete.\r\n" + self.flash_end())
            elif cmd == "nand write 0x42000000 0x3a20000 0x20000":
                self.out("\r\nNAND write: device 0 offset 0x3a20000, size 0x20000\r\n" + self.flash_end())
            elif cmd.startswith("nand read 0x42000000"):
                self.out("\r\nNAND read: device 0 offset 0x2500000, size 0x340000\r\nOK\r\n")
            elif cmd.startswith("md "):
                self.out("33333333: 33 33 33 33 cc cc cc cc 88 88 88 88 dd dd dd dd    3333........\r\n"
                         "42000010: ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff    ................\r\n")
            elif cmd.startswith("nand read 0x44000000"):
                self.out("\r\nNAND read: device 0 offset 0x2500000, size 0x1520000\r\nOK\r\n")
            elif cmd.startswith("cmp.b "):
                count = int(cmd.split()[-1], 0)
                if self.cmp_diff:
                    self.out("byte at 0x42840010 (0x5a) != byte at 0x44840010 (0x5b) (offset 0x00640010)\r\n")
                    count -= 1
                self.out("Total of %d byte(s) were the same\r\n" % count)
            elif cmd.startswith("echo "):
                # the real one has echo (command table entry 15): it prints its arguments without their quotes
                args_ = [a[1:-1] if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'" else a
                         for a in cmd[5:].split()]
                self.out(" ".join(args_) + "\r\n")
            elif cmd != "":
                self.out("Unknown command '%s' - try 'help'\r\n" % cmd.split()[0])
            self.out("=> ")


class FakeUBootAtPrompt(FakeUBoot):
    """U-Boot sitting at its prompt: a run that stopped in its stage 2b, 2c or 3, or the window catcher
    (2026-12-26, review 38). No banner and no boot window - the prompt loop only."""

    def run(self):
        time.sleep(0.2)
        self.entered = True
        self.out("\r\nU-Boot 2013.04 (Apr 02 2023 - 19:16:29)\r\n=> ")
        self.prompt_loop()


class FakeLinux(threading.Thread):
    """The console of the booted first-boot image: boot lines, askfirst's request for Enter, then
    a root shell that echoes what is typed and answers the tool's sentinels."""

    PROMPT = "root@OpenWrt:/# "
    SENTINEL = re.compile(r'^(.*); echo "__E2628_DONE_(\d+)__:\$\?"$')

    def __init__(self, boot_lines=3, never_ask=False, hang_on=None, slow_on=None, cut_prompt=False,
                 kernel_noise=False, cut_sync=False, noise_midtag=False, noise_marker=False,
                 report_lines=0, report_gap=0.15, selfcheck=0, selfcheck_wait=1.5, ignore_enter=False,
                 burst_after=None, burst_lines=0, burst_gap=0.1):
        super().__init__(daemon=True)
        self.boot_lines, self.never_ask, self.hang_on = boot_lines, never_ask, hang_on
        # selfcheck: 0 none; 1 the lines of image 20261222e's boot-time self-check - the first report
        # some time after the prompt line, the second one only when no Enter comes within
        # selfcheck_wait seconds; 2 the first report never ends
        self.selfcheck, self.selfcheck_wait = selfcheck, selfcheck_wait
        self.selfcheck_delay = 0.3
        # ignore_enter: keys arrive but no shell ever answers (what a dead receive path looks like)
        self.ignore_enter = ignore_enter
        self.report1_done_at = self.finished_at = self.enter_at = None
        self.reported = False
        self.slow_on = slow_on
        self.cut_prompt, self.kernel_noise = cut_prompt, kernel_noise
        # where else a kernel line may land: in the sync token, in the middle of a tag, or as a
        # line of its own that carries marker-shaped text while the command is still running
        self.cut_sync, self.noise_midtag, self.noise_marker = cut_sync, noise_midtag, noise_marker
        # a start script keeps writing timestamped lines to the console after the prompt line
        self.report_lines, self.report_gap = report_lines, report_gap
        self.last_report = 0.0
        self.max_report_gap = 0.0               # the longest real pause between two report lines
        self.enter_after_report = None
        self.to_dev, self.from_dev = queue.Queue(), queue.Queue()
        self.commands, self.enters = [], 0
        self.activated = False
        self.enter_keys = None                  # the first chunk with CR or LF in it: what activated the console
        self.on_reboot = None                     # what 'reboot' does (FakeLinuxThenUBoot)
        # (s13) a kernel burst after the status of one command: a line every burst_gap seconds; keys that
        # arrive while it runs are lost, as on the board on 2026-12-23 22:46
        self.burst_after, self.burst_lines, self.burst_gap = burst_after, burst_lines, burst_gap
        self.bursting, self.lost, self.burst_done_at = False, [], None
        self.arrivals = []                        # (command, when its last key arrived)

    def out(self, s):
        self.from_dev.put(s.encode() if isinstance(s, str) else s)

    def getc(self, timeout):
        try:
            return self.to_dev.get(timeout=timeout)
        except queue.Empty:
            return None

    def readline(self):
        line = bytearray()
        while True:
            c = self.getc(15)
            if c is None:
                return None
            if self.bursting:                        # (s13) keys that arrive while the console writes are lost
                self.lost.append(bytes(c))
                continue
            for b in c:
                if b == 0x0D:
                    self.out("\r\n")
                    self.arrivals.append((bytes(line).decode("latin-1"), time.monotonic()))
                    return bytes(line)
                line.append(b)
                self.out(chr(b))

    def _burst(self):
        """Kernel lines after a command's status, as the board's console wrote the driver's lines after the
        shell had answered (2026-12-23 22:46). The first comes after burst_gap seconds."""
        for i in range(self.burst_lines):
            time.sleep(self.burst_gap)
            self.out("[  205.%06d] fake kernel line %d of the burst\r\n" % (874300 + i, i))
        self.bursting = False
        self.burst_done_at = time.monotonic()

    def run(self):
        for i in range(self.boot_lines):
            self.out("[    0.%06d] fake boot line %d\r\n" % (i * 1000, i))
            time.sleep(0.01)
        if self.never_ask:
            self.out("Kernel panic - not syncing: fake\r\n")
            return
        if self.cut_prompt:
            # as the real board printed it on 2026-12-21 23:20:03: two kernel lines cut into the prompt
            self.out("Please press Enter to act[    3.955905] random: crng init done\r\n")
            self.out("ivate this conso[    3.960918] procd: - init -\r\n")
            self.out("le.\r\n")
        else:
            self.out("\r\nPlease press Enter to activate this console.\r\n")
        if self.selfcheck:
            # as on the board: the self-check starts only once the one-shot script is done, so its
            # first report comes after the prompt line
            time.sleep(self.selfcheck_delay)
            self.out("e2628-selfcheck: report 1, uptime 4s\r\n")
        for i in range(self.report_lines):
            self.out("[    4.%06d] fake report line %d\r\n" % (i * 1000, i))
            self.last_report = time.monotonic()
            time.sleep(self.report_gap)
        if self.selfcheck == 1:
                self.out("e2628-selfcheck: report 1 done\r\n")
                self.report1_done_at = self.last_report = time.monotonic()
        while True:
            waiting = self.selfcheck == 1 and not self.reported
            c = self.getc(self.selfcheck_wait if waiting else 15)
            if c is None:
                # WAIT seconds without an Enter: the second report, as long as askfirst still waits
                self.out("e2628-selfcheck: report 2, uptime 29s\r\nFR=0x00000090\r\ne2628-selfcheck: finished\r\n")
                self.last_report = self.finished_at = time.monotonic()
                self.reported = True
                continue
            if b"\r" in c or b"\n" in c:
                self.enters += 1
                if self.enter_keys is None:
                    self.enter_keys = c
                self.enter_after_report = time.monotonic() - self.last_report
                if self.enter_at is None:           # the first Enter is the one that activates
                    self.enter_at = time.monotonic()
                if self.ignore_enter:
                    continue
                break
        self.activated = True
        time.sleep(0.3)
        self.out("\nBusyBox v1.38.0 built-in shell (ash)\nZXHN E2628 first boot (fake)\n")
        self.out(self.PROMPT)
        while True:
            raw = self.readline()
            if raw is None:
                return
            cmd = raw.decode("latin-1")
            self.commands.append(cmd)
            if cmd == 'echo "__E2628_SYNC__"':
                if self.cut_sync:
                    self.out("__E2628_SY[    5.500000] random: cut into the token\r\nNC__\r\n")
                else:
                    self.out("__E2628_SYNC__\r\n")
                self.out(self.PROMPT)
                continue
            if cmd == "reboot" and self.on_reboot is not None:
                self.on_reboot()
                return
            m = self.SENTINEL.match(cmd)
            if not m:
                self.out("sh: not a line this fake expects\r\n")
                self.out(self.PROMPT)
                continue
            body, n = m.group(1), m.group(2)
            self.out("output of: %s\r\n" % body)
            if self.hang_on and body.startswith(self.hang_on):
                if self.noise_marker:
                    self.out("[    7.123456] net link up __E2628_DONE_%s__:0\r\n" % n)
                continue
            if self.slow_on and body.startswith(self.slow_on):
                time.sleep(0.6)                 # the command takes a while; the tool has to wait
            status = "1" if body in ("test 1 = 2", "false") else "0"
            if self.burst_after and self.burst_lines and body.startswith(self.burst_after):
                # (s13) the console starts writing before the shell's status is out, as on the board
                self.bursting = True
                threading.Thread(target=self._burst, daemon=True).start()
            if self.kernel_noise:
                # a kernel line lands between the sentinel's colon and the status digit
                self.out("__E2628_DONE_%s__:[    7.123456] random: quick let's go\r\n%s\r\n" % (n, status))
            elif self.noise_midtag:
                # a kernel line lands inside the tag itself
                self.out("__E2628_D[    7.123456] random: cut into the tag\r\nONE_%s__:%s\r\n" % (n, status))
            else:
                self.out("__E2628_DONE_%s__:%s\r\n" % (n, status))
            self.out(self.PROMPT)


class FakeBootThenLinux(FakeLinux):
    """A U-Boot prompt that hands over to the image's console on 'bootm'."""

    def __init__(self, bad_crc=False, tftp_fail=False, **kw):
        super().__init__(**kw)
        self.bad_crc = bad_crc
        self.tftp_fail = tftp_fail

    def run(self):
        self.out("=> ")
        while True:
            raw = self.readline()
            if raw is None:
                return
            cmd = raw.decode("latin-1")
            self.commands.append(cmd)
            if cmd.startswith("bootm"):
                self.out("## Booting kernel from Legacy Image at 42000000 ...\r\n   Image Name:   ARM OpenWrt Linux-6.18.55\r\n"
                         "   Image Type:   ARM Linux Kernel Image (uncompressed)\r\n   Data Size:    2922732 Bytes = 2.8 MiB\r\n"
                         "   Load Address: 40008000\r\n   Entry Point:  40008000\r\n   Verifying Checksum ... ")
                if self.bad_crc:
                    self.out("Bad Data CRC\r\n=> ")
                    continue
                self.out("OK\r\n   Loading Kernel Image ... OK\r\nOK\r\n\r\nStarting kernel ...\r\n\r\n")
                break
            if self.tftp_fail and cmd.startswith("tftp"):
                self.out("Using zxeth0 device\r\nTFTP from server 192.168.5.2\r\n"
                         "ping failed; host 192.168.5.2 is not alive\r\n=> ")
                continue
            self.out("done\r\n=> ")
        super().run()


class FakeLinuxThenUBoot(FakeLinux):
    """The image's console; on 'reboot' the board restarts into U-Boot's power-on dialogue."""

    def __init__(self, password, ub_kw=None, **kw):
        super().__init__(**kw)
        self.password, self.ub, self.ub_kw = password, None, ub_kw or {}
        self.on_reboot = self.restart

    def restart(self):
        # as the board printed it on 2026-12-22 22:42: procd's shutdown, then U-Boot from its first line
        self.out("[  918.031703] procd: - shutdown -\r\n[  919.448525] procd: - SIGTERM processes -\r\n"
                 "[  921.450371] procd: - reboot -\r\n[  922.451101] reboot: Restarting system\r\n\r\n"
                 "Boot SPI NAND\r\nstart read bootheader\r\n")
        self.ub = FakeUBoot(self.password, **self.ub_kw)
        self.ub.to_dev, self.ub.from_dev = self.to_dev, self.from_dev
        self.ub.run()


class FakeResetThenLinux(FakeBootThenLinux):
    """A U-Boot prompt whose 'reset' makes the board start again: the bootloader's own start of slot B
    (the lines the board printed on 2026-12-23 07:22), then the image's console."""

    def run(self):
        self.out("=> ")
        while True:
            raw = self.readline()
            if raw is None:
                return
            cmd = raw.decode("latin-1")
            self.commands.append(cmd)
            if cmd == "reset":
                self.out("resetting ...\r\n\r\n\r\nBoot SPI NAND\r\n\r\nU-Boot 2013.04 (fake)\r\n"
                         "pdt_getimg select = 1, serial0=0x2, serial1=0x3,\r\n"
                         "zteboot_verify_kernel:175 verify kernel success!!\r\n"
                         "zteboot_verify_fs:242 verify fs success!!\r\n"
                         "Booting Legacy Image at 42020020 ...\r\n   Verifying Checksum ... OK\r\n"
                         "   Loading Kernel Image ... OK\r\nOK\r\n\r\nStarting kernel ...\r\n\r\n")
                break
            self.out("done\r\n=> ")
        FakeLinux.run(self)


class Selftest:
    def __init__(self):
        self.n = 0
        self.skipped = []

    def ok(self, cond, what):
        self.n += 1
        if not cond:
            raise AssertionError("self-test %d failed: %s" % (self.n, what))
        print("  ok  %s" % what)

    def skip(self, what):
        """A check that cannot be judged while the machine is busy: said so, not passed off as a pass."""
        self.skipped.append(what)
        print("  skip  %s" % what)

    def refused(self, e, needle, what):
        self.ok(isinstance(e, SystemExit) and needle in str(e), what)

    def run(self, tmp):
        print("gate:")
        table = set(re.findall(r"(?m)^ *\d+  @0x[0-9a-f]+  ([A-Za-z0-9?_-]+)",
                               (HERE.parent / "uboot-re" / "cmdtable.txt").read_text(encoding="utf-8")))
        self.ok(len(table) == 43, "the U-Boot command table record has the 43 entries read from the image")
        self.ok(not ((SAFE | ENV | BOOT) - table),
                "every top-level command the whitelist may send is in this U-Boot's command table (%s)" % (
                    (SAFE | ENV | BOOT) - table or "all present"))
        self.ok(not ({"crc32", "iminfo", "imlist", "saveenv", "upgrade", "xmodem"} & (SAFE | ENV | BOOT)),
                "crc32/iminfo/imlist are not commands here and are not offered; saveenv/upgrade/xmodem are not whitelisted")
        denied = ["saveenv", "upgrade boot", "upgrade version", "nand scrub 0x3a20000", "nand markbad 0x0",
                  "nand biterr 0x0 0", "nand erase 0x0 0x20000", "nand erase.chip",
                  "nand erase clean 0x3a20000 0x20000", "nand erase 0x3a20000 0x40000",
                  "nand erase 0x3a20000 0x20000 extra", "nand write 0x42000000 0x2500000 0x1000",
                  "watchdog 10", "mw 0x42000000 0", "mm 0x47f00000", "boot", "bootd", "run autorun",
                  "autorun", "cspnand erase 0 1", "cspboot init", "setenv autostart yes",
                  "setenv autostart no", "setenv verify n", "setenv bootcmd bootm 0x42000000",
                  "setenv ipaddr 192.168.5.1 extra", "setenv ipaddr 192.168.5.1x", "setenv serverip",
                  "printenv | nand erase.chip", "printenv && reset", "printenv || reset", "printenv > x",
                  "printenv 2>x", "printenv &", "nand dump 0x3a20000 << x",
                  "tftp 0x42000000 ramboot.uImage extra", "printenv\tx", "printenv\u00a0x",
                  "printenv\x7f", "printenv\x1b[U",
                  "mii write a 0 0x1140", "printenv; saveenv", "printenv; nand scrub 0", "go 0x40008000",
                  "bootm 0x42000000", "reset", "env default -a", "printenv $(nand info)",
                  "tftp 0x42000000 x; bootm 0x42000000", "nand", "NAND SCRUB 0", "saveenv; printenv",
                  "crc32 0x42000040 0x2c98ec", "crc32 0x42000000 0x2c992c", "iminfo 0x42000000", "imlist",
                  "xmodem 0x42000000", "i2c crc32 0 0 0x0 16", "i2c probe", "loadb 0x42000000", "env default -a",
                  "fdt addr 0x42000000", "go 0x42000040", "tftp ramboot.uImage", "tftp 0x47f00000 x",
                  "tftp 0x40008000 x", "tftp 0x42000000", "nand read 0x47f00000 0x0 0x1000",
                  "nand read 0x42000000 0x0 0x10000000", "nand read 0x42000000 0x0", "nand read 0x42000000 x 0x10"]
        self.ok(not check_line("nand erase 0x3a20000 0x20000")[0], "the header erase is refused by default")
        self.ok(check_line("nand erase 0x3a20000 0x20000", allow_erase=True)[2] == {"erase"},
                "the header erase is allowed with --allow-erase, flagged")
        self.ok(check_line("nand erase 0X3A20000 0X20000", allow_erase=True)[0], "hex digits are case-insensitive")
        self.ok(not check_line("nand erase 0x3a20000 0x20000; bootm 0x42000000", allow_erase=True)[0],
                "a chain with an unallowed part is refused as a whole")
        allowed = ["printenv", "nand info", "nand bad", "nand dump 0x3a20000", "nand dump 0x1c20000",
                   "nand read 0x42000000 0x2500000 0x1000",
                   "ping 192.168.5.2", "md 0x47f00000 20",
                   "mii info", "mii read a 0", "tftp 0x42000000 ramboot.uImage", "help nand", "version", "bdinfo", "coninfo",
                   "printenv autostart", "setenv ipaddr 192.168.5.1; setenv serverip 192.168.5.2",
                   "setenv serverip 192.168.5.2"]
        for c in denied:
            self.ok(not check_line(c)[0], "refused by default: %s" % c)
        for c in allowed:
            self.ok(check_line(c)[0], "allowed: %s" % c)
        for c, flags in (("nand erase 0x250_0000 0x1520000", {"allow_flash": True}),
                         ("nand write 0x42000000 +0x2500000 0x1000", {"allow_flash": True}),
                         ("nand write 0x42000000 0x 0x1000", {"allow_flash": True}),
                         ("nand erase.chip 0x2500000 0x1520000", {"allow_flash": True}),
                         ("nand write.uboot 0x42000000 0x2500000 0x1000", {"allow_flash": True}),
                         ("nand erase 0x3a20000 0x20000 | reset", {"allow_erase": True})):
            self.ok(not check_line(c, **flags)[0], "refused even with its flag: %s" % c)
        self.ok(check_line("nand erase 2500000 1520000", allow_flash=True)[2] == {"flash"},
                "hex without 0x is read as hex by U-Boot too, and passes the same way")
        self.ok(check_line("nand write 0x42000000 0x2500000 0x1000", allow_flash=True)[2] == {"flash"},
                "nand write inside slot B allowed with --allow-flash")
        for c in ("nand write 0x42000000 0x1c20000 0x1000",            # slot A
                  "nand write 0x42000000 0x3a1f000 0x2000",           # crosses the slot-B end
                  "nand write 0x42000000 0x3a20000 0x1000",           # the header block
                  "nand write 0x42000000 0x2500000"):                 # missing size
            self.ok(not check_line(c, allow_flash=True)[0], "refused even with --allow-flash: %s" % c)
        self.ok(check_line("nand write 0x42000000 0x3a1f000 0x1000", allow_flash=True)[0],
                "nand write up to the last byte before the header allowed")
        # The permanent install (E2628-R11): the slot's kernel and rootfs area first, the version header last.
        self.ok("cmp" in table, "cmp is a command of this U-Boot (command table record)")
        for c in ("nand erase 0x2500000 0x1520000", "nand erase 0x2500000 0x20000", "nand erase 0x2840000 0x11e0000"):
            self.ok(not check_line(c)[0] and not check_line(c, allow_erase=True)[0]
                    and check_line(c, allow_flash=True)[2] == {"flash"},
                    "erasing whole blocks inside slot B needs --allow-flash: %s" % c)
        for c in ("nand erase 0x2500000 0x1000",             # not whole blocks
                  "nand erase 0x24ff000 0x20000",           # before slot B
                  "nand erase 0x2500000 0x1540000",        # over the header block
                  "nand erase 0x3a20000 0x1520000",        # the header and what follows
                  "nand erase 0x2500000", "nand erase 0x2500000 0x20000 0x0",
                  "nand erase clean 0x2500000 0x1520000"):
            self.ok(not check_line(c, allow_flash=True, allow_erase=True)[0], "refused even with --allow-flash: %s" % c)
        header = "nand write 0x42000000 0x3a20000 0x20000"
        self.ok(not check_line(header, allow_flash=True, allow_erase=True)[0] and check_line(header, allow_header=True)[2] == {"header"},
                "the version header block is written only with --allow-header, flagged")
        for c in ("nand write 0x42000000 0x3a20000 0x40000", "nand write 0x42000000 0x3a00000 0x40000",
                  "nand write 0x44000000 0x3a20000 0x20000", "nand write 0x42000020 0x3a20000 0x20000",
                  "nand write 0x42000000 0x3a20000", "nand write 0x42000000 0x3a20000 0x1000"):
            self.ok(not check_line(c, allow_header=True, allow_flash=True)[0], "refused even with --allow-header: %s" % c)
        self.ok(not check_line("nand write 0x44000000 0x2500000 0x1000", allow_flash=True)[0],
                "nand write inside slot B only from the download address")
        self.ok(check_line("nand read 0x44000000 0x2500000 0x1520000") == (True, "ok", set()),
                "the slot is read back to 0x44000000")
        self.ok(check_line("nand read 0x42000000 0x2500000 0x340000")[0], "the kernel area is read to the boot address")
        self.ok(not check_line("nand read 0x45000000 0x2500000 0x1000")[0] and not check_line("nand read 0x44000000 0x0 0x10000000")[0],
                "no other read-back address, and not past U-Boot")
        self.ok(check_line("cmp.b 0x42000000 0x44000000 0x1520000")[2] == {"compare"},
                "cmp.b of the download and the read-back is allowed and flagged (read-only)")
        for c in ("cmp.b 0x42000000 0x47f00000 0x1000", "cmp.b 0x40000000 0x44000000 0x1000", "cmp.b 0x42000000 0x44000000",
                  "cmp.b 0x42000000 0x44000000 0", "cmp.w 0x42000000 0x44000000 0x1000"):
            self.ok(not check_line(c)[0], "cmp refused: %s" % c)
        self.ok(not check_line(header + "; bootm 0x42000000", allow_header=True)[0],
                "a header write chained with a boot is refused unless both are allowed")
        self.ok(check_line(header + "; bootm 0x42000000", allow_boot=True, allow_header=True)[2] == {"header", "boot"},
                "the flags of a chain are the union")
        self.ok(check_line("bootm 0x42000000", allow_boot=True)[2] == {"boot"}, "bootm allowed with --allow-boot, flagged")

        print("masking:")
        m = Masker([b"secretpw"])
        out = m.push(b"passwd is error,input passwd = 11se") + m.push(b"cretpw\nnext") + m.flush()
        self.ok(b"secretpw" not in out and b"********" in out and out.endswith(b"11********\nnext"),
                "a secret split across pushes is masked")
        m = Masker([b"secretpw"])
        out = b"".join(m.push(bytes([c])) for c in b"11secresecretpw\n") + m.flush()
        self.ok(out == b"11secre********\n", "a secret inside a longer partial match, pushed byte by byte")
        m = Masker([b"secretpw"])
        self.ok(m.push(b"passwd = secretp") == b"passwd = " and m.flush() == b"*******",
                "an unterminated partial secret is held back and masked at the end")
        self.ok(mask_passwd_line("x passwd is error,input passwd = 11secretpw\r\n")
                == "x passwd is error,input passwd = <masked>\r\n", "a refused-password echo line is masked")
        self.ok(mask_passwd_line("plain line\n") == "plain line\n", "other lines untouched")

        print("enter, with stray keys from the boot window:")
        dev = FakeUBoot(b"secretpw", enter_delay=0.5)
        dev.start()
        log = Logger(tmp, "selftest", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10), "the three key presses reach the shell")
        time.sleep(0.3)
        self.ok(dev.entered and not dev.booted, "the simulated U-Boot sits in its shell")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok("passwd is error,input passwd = <masked>" in text, "the flush line's echo is masked in the log")
        self.ok("now[12:" not in text and "shell reached" in text, "tool notes end with a newline")

        class A:
            timeout, tftp_timeout, expect_tftp_size, allow_erase = 5, 10, None, False
        args = A()
        Path(tmp / "boot.txt").write_text("printenv\nbootm 0x42000000\n", encoding="utf-8")
        Path(tmp / "s.txt").write_text("# comment\nprintenv autostart\nprintenv\nping 192.168.5.2\n"
                                       "tftp 0x42000000 ramboot.uImage\n", encoding="utf-8")
        args.script = tmp / "boot.txt"
        self.ok(not do_run(console, log, args, False, False), "a script with bootm is refused without --allow-boot")
        self.ok(all(c == "" for c in dev.commands), "nothing of the refused script was sent (only the empty sync line)")
        args.script = tmp / "s.txt"
        self.ok(not do_run(console, log, args, True, False) and all(c == "" for c in dev.commands[7:]),
                "a script that downloads a file is refused without --expect-tftp-size, and nothing is sent")
        args.expect_tftp_size = (HERE / "tftp-root" / "ramboot.uImage").stat().st_size
        self.ok(do_run(console, log, args, True, False), "an allowed script runs")
        self.ok(dev.commands[-6:] == ["", "printenv autostart", "printenv", "ping 192.168.5.2",
                                      "printenv autostart", "tftp 0x42000000 ramboot.uImage"],
                "commands arrive in order, with the autostart check inserted before tftp")
        args.expect_tftp_size = 5
        try:
            send_command(console, log, args, "tftp 0x42000000 ramboot.uImage", allow_boot=True, allow_flash=False)
            raise AssertionError("tftp size mismatch not detected")
        except SystemExit as e:
            self.ok("expected 5" in str(e), "the tftp byte count is checked against --expect-tftp-size")
        args.expect_tftp_size = None
        self.ok(send_command(console, log, args, "saveenv", True, False) is None and dev.commands[-1].startswith("tftp"),
                "a refused interactive command is not sent")
        log.close()
        self.ok(b"secretpw" not in log.raw_path.read_bytes() and b"secretpw" not in log.txt_path.read_bytes(),
                "the password is in neither log")

        print("enter, with a stray key arriving after the flush line:")
        dev = FakeUBoot(b"secretpw", late_stray=True)
        dev.start()
        log = Logger(tmp, "selftest-late", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10) and dev.entered, "a late stray key is retried and the shell is reached")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok("stray characters" in text and b"secretpw" not in log.raw_path.read_bytes(), "the retry is reported and the password stays masked")
        log.close()

        print("enter --resume, U-Boot already put into boot mode by the '1' test:")
        dev = FakeUBoot(b"secretpw", start_in_boot=True)
        dev.start()
        log = Logger(tmp, "selftest-resume", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10, resume=True), "the password step goes on from the prompt and reaches the shell")
        time.sleep(0.3)
        self.ok(dev.entered and not dev.booted, "the simulated U-Boot sits in its shell")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok("'1'" not in text and "resuming in boot mode" in text, "no '1' was sent again")
        self.ok("shell reached" in text, "the run is reported as ended at the shell")
        log.close()
        self.ok(b"secretpw" not in log.raw_path.read_bytes() and b"secretpw" not in log.txt_path.read_bytes(),
                "the password is in neither log of the resumed run")
        dev = FakeUBoot(b"secretpw")
        dev.start()
        log = Logger(tmp, "selftest-resume-wrong", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_enter(console, log, b"secretpw", 10, resume=True) and dev.booted and not dev.entered,
                "--resume on a U-Boot that is not in boot mode: the empty line only makes it boot, nothing else is sent")
        log.close()

        print("wrong password:")
        dev = FakeUBoot(b"secretpw")
        dev.start()
        log = Logger(tmp, "selftest-wrong", [b"wrongpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_enter(console, log, b"wrongpw", 10), "a wrong password is reported as refused")
        self.ok(not dev.entered, "the simulated U-Boot stays at the password prompt")
        log.close()
        self.ok(b"wrongpw" not in log.raw_path.read_bytes(), "the wrong password is not in the log")

        print("missed boot window:")
        dev = FakeUBoot(b"secretpw", ignore_key=True)
        dev.start()
        log = Logger(tmp, "selftest-miss", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_enter(console, log, b"secretpw", 10), "a missed boot window is reported")
        self.ok(dev.booted, "the simulated U-Boot went on booting")
        log.close()

        print("interrupt key lost on the wire:")
        dev = FakeUBoot(b"secretpw", drop_interrupt=2)
        dev.start()
        log = Logger(tmp, "selftest-lostkey", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10) and dev.entered and not dev.booted,
                "two lost interrupt keys are retried and the shell is still reached")
        log.close()

        print("tftp:")
        root = tmp / "tftproot"
        root.mkdir()
        payload = bytes(range(256)) * 40
        (root / "f.bin").write_bytes(payload)
        (root / "empty.bin").write_bytes(b"")
        (root / "exact.bin").write_bytes(b"x" * 1024)
        events = []
        srv = TftpServer(root, "127.0.0.1", port=0)
        t = threading.Thread(target=srv.serve_forever, args=(events.append,), daemon=True)
        t.start()
        for _ in range(50):
            if srv.sock:
                break
            time.sleep(0.05)
        port = srv.sock.getsockname()[1]
        self.ok(self.tftp_get(port, b"f.bin") == payload, "file served intact")
        self.ok(self.tftp_get(port, b"empty.bin") == b"", "empty file served")
        self.ok(self.tftp_get(port, b"exact.bin") == b"x" * 1024, "multiple-of-512 file served")
        self.ok(self.tftp_get(port, b"f.bin", blksize=1024) == payload, "blksize option honoured")
        # a client that answers one block later than the server's one-second wait: the block goes out again
        # and the file still arrives intact (2026-12-23 18:30: with the old server U-Boot began the download again)
        self.ok(self.tftp_get_slow(port, b"f.bin", 7, 1.4) == payload, "a late ACK gets the block again, file intact")
        self.ok(self.tftp_get_slow(port, b"f.bin", 1, 1.4) == payload, "a late ACK on the first block, file intact")
        self.ok(self.tftp_get(port, b"../f.bin") is None, "path traversal refused")
        self.ok(self.tftp_get(port, b"nope.bin") is None, "missing file refused")
        self.ok(srv.resolve(b"sub/../../x") is None and srv.resolve(b"f.bin") == (root / "f.bin").resolve(),
                "name resolution")
        srv.stop.set()
        t.join(2)
        # a client that answers nothing at all: the server gives up after its tries (3 here) and says so
        events3 = []
        srv3 = TftpServer(root, "127.0.0.1", port=0, tries=3)
        t3 = threading.Thread(target=srv3.serve_forever, args=(events3.append,), daemon=True)
        t3.start()
        for _ in range(50):
            if srv3.sock:
                break
            time.sleep(0.05)
        t0 = time.monotonic()
        gave_up = self.tftp_get_silent(srv3.sock.getsockname()[1], b"f.bin", events3)
        waited = time.monotonic() - t0
        self.ok(gave_up and 2 <= waited <= 9 and any("after 3 tries, gave up after 512 bytes" in e for e in events3),
                "a client that never answers: the server sends the block again and gives up after its tries "
                "(%.1f s), and logs it" % waited)
        srv3.stop.set()
        t3.join(2)

        print("scripts against the served image:")
        import zlib
        image = (HERE / "tftp-root" / "ramboot.uImage").read_bytes()
        magic, _hcrc, _t, size, load, ep, _dcrc, _os, _arch, _typ, _comp, _name = struct.unpack(">7I4B32s", image[:64])
        self.ok(magic == 0x27051956 and load == ep == 0x40008000,
                "the served image is a uImage whose load address is the entry point, 0x40008000")
        self.ok(len(image) == 64 + size, "the served image ends where its payload ends")
        crc = zlib.crc32(image[64:64 + size]) & 0xFFFFFFFF
        self.ok(crc == _dcrc, "the served payload matches the CRC in its own header")
        prep = (HERE / "scripts" / "02-ramboot-prep.txt").read_text(encoding="utf-8")
        boot = (HERE / "scripts" / "03-ramboot.txt").read_text(encoding="utf-8")
        # this U-Boot has no crc32 command: the image is verified by bootm itself
        self.ok(not any(l.startswith("crc32") for n, l in list(script_commands(HERE / "scripts" / "02-ramboot-prep.txt"))
                        + list(script_commands(HERE / "scripts" / "03-ramboot.txt"))),
                "neither script uses 'crc32' (not a command of this U-Boot)")
        m = re.search(r"Bytes transferred = (\d+) \(([0-9a-f]+) hex\)", prep)
        self.ok(bool(m) and int(m.group(1)) == len(image) and int(m.group(2), 16) == len(image),
                "02-ramboot-prep.txt names the served image's byte count (%d)" % len(image))
        m = re.search(r"sha256 `?([0-9a-f]{64})", boot)
        self.ok(bool(m) and m.group(1) == hashlib.sha256(image).hexdigest(),
                "03-ramboot.txt names the served image's sha256 (what the server hands out)")
        m = re.search(r"--expect-tftp-size (\d+)", boot)
        self.ok(bool(m) and int(m.group(1)) == len(image), "03-ramboot.txt names the served image's byte count")
        self.ok("tftp 0x42000000 ramboot.uImage" in prep.splitlines() and "tftp 0x42000000 ramboot.uImage" in boot.splitlines(),
                "both scripts download the file the server serves")
        # the three samples of 04-ram-sample.txt sit at 0x42000000 + offset: the header, the middle
        # of the payload, the last 0x2c bytes (a wrong base once gave ten-digit addresses)
        ram = [l for _, l in script_commands(HERE / "scripts" / "04-ram-sample.txt")]
        offs = [int(m.group(1), 16) - 0x42000000
                for m in (re.fullmatch(r"md 0x([0-9a-f]{8}) 0x40", l) for l in ram) if m]
        self.ok(len(ram) == 3 and len(offs) == 3 and offs[0] == 0 and all(o % 4 == 0 for o in offs)
                and len(image) // 2 <= offs[1] <= len(image) // 2 + 0x100 and len(image) - 0x40 <= offs[2] < len(image),
                "04-ram-sample.txt samples the served image's start, middle and tail (%s of %d bytes)"
                % (" ".join("0x%x" % o for o in offs), len(image)))
        ro = [l for _, l in script_commands(HERE / "scripts" / "20-linux-readonly.txt")]
        self.ok(len(ro) >= 26 and all(check_linux_line(l)[0] for l in ro),
                "every line of 20-linux-readonly.txt passes the Linux read-only whitelist (%d lines)" % len(ro))

        print("linux read-only whitelist:")
        allowed = ["cat /proc/mtd", "cat /proc/cmdline /proc/version", "uname -a", "dmesg", "dmesg | tail -n 80",
                   "dmesg | grep -i -E 'denali|nand|ecc|phy'", "hexdump -n 512 -C /dev/mtd8ro", "devmem 0x94000000",
                   "devmem 0x9a100004 32", "dd if=/dev/mtd8ro bs=2048 count=1 | hexdump -C", "ip addr show", "ip link",
                   "ifconfig", "ifconfig eth0", "cat /tmp/e2628-oneshot.log", "logread | tail -n 40",
                   "cat /sys/class/mtd/mtd8/name; ls /sys/class/net", "timeout 5 cat /proc/mtd", "sysctl -a",
                   "netstat -rn", "sleep 2 && cat /proc/uptime", "sha256sum /dev/mtd8ro", "grep -c zte /proc/device-tree/compatible",
                   "ls /sys/class/net/eth0", "devmem 0x94000044 w", "ifconfig -a", "sysctl -n kernel.panic",
                   "ls /sys/bus/platform/drivers/syscon-reboot", "grep -i cma /proc/meminfo"]
        for c in allowed:
            self.ok(check_linux_line(c)[0], "allowed: %s" % c)
        denied = ["devmem 0x94000000 32 0x1", "devmem 0x94000000 32 1", "reboot", "halt", "poweroff",
                  "echo b > /proc/sysrq-trigger", "cat /proc/mtd > /tmp/x", "cat /proc/mtd >> /tmp/x",
                  "mtd erase slot1-header", "mtd write x 8", "flash_erase /dev/mtd8 0 1", "dd if=/dev/zero of=/dev/mtd8",
                  "dd of=/tmp/x if=/dev/mtd8ro", "ip link set eth0 up", "ip addr add 192.168.5.2/24 dev eth0",
                  "ifconfig eth0 up", "ifconfig eth0 192.168.5.2", "e2628-commit", "e2628-raw-erase", "firstboot",
                  "jffs2reset", "cat /dev/mem", "hexdump /dev/mtd8", "hexdump -n 4 /dev/mem", "cat ../etc/passwd",
                  "cat /etc/../shadow", "mount -t proc proc /proc", "umount /tmp", "rm -rf /tmp/*",
                  "touch /etc/e2628-accepted", "sysctl -w kernel.panic=0", "uci set system.@system[0].hostname=x",
                  "insmod x.ko", "dmesg -c", "logread -f", "sort -o /tmp/x", "cat /proc/mtd; reboot",
                  "cat /proc/mtd && e2628-commit", "cat /proc/mtd | tee /tmp/x", "cat $(cat /proc/cmdline)",
                  "cat `uname`", "ls > /tmp/x", "cat /proc/mtd &", "cat /proc/mtd || reboot", "cat; reboot",
                  "sleep 5; reboot", "cat /tmp/x; cat /dev/mem", "mtd", "ubiattach -m 8", "ubiformat /dev/mtd8",
                  "cat", "grep zte", "head -n 3", "timeout 3 cat", "cat /proc/mtd | cat", "wc", "strings",
                  "devmem -l 0x94000000 0x1", "devmem -w 0x94000044 32 1", "devmem -f /dev/mem 0x94000044",
                  "dmesg -n 1", "dmesg -s", "cat -v /proc/mtd", "ip -b /tmp/x", "ip -4 addr show",
                  "tail -f /tmp/e2628-trial.log", "logread -e x", "sysctl -p /etc/sysctl.conf",
                  "ifconfig -s eth0", "cat /proc/${X}", "cat /proc/$X", "devmem 0x94000000 0x1",
                  "timeout 2 devmem 0x94000044 32 1", "timeout 2 reboot"]
        for c in denied:
            self.ok(not check_linux_line(c)[0], "refused: %s" % c)

        print("linux insmod (--allow-insmod; the iwlwav driver test of 2026-12-23):")
        mods = ("/lib/iwlwav/mtlkroot.ko", "/lib/iwlwav/mtlk.ko")
        for c in ("insmod /lib/iwlwav/mtlkroot.ko", "insmod /lib/iwlwav/mtlk.ko",
                  "sha256sum /lib/iwlwav/mtlkroot.ko /lib/iwlwav/mtlk.ko", "lsmod; insmod /lib/iwlwav/mtlk.ko"):
            self.ok(check_linux_line(c, mods)[0] and not check_linux_line(c)[0], "allowed only with the flag: %s" % c)
        for c in ("rmmod mtlk", "modprobe mtlk", "insmod", "insmod /lib/iwlwav/../etc/x.ko",
                  "insmod /lib/iwlwav/mtlk.ko panic_on_fw_error=1", "insmod -f /lib/iwlwav/mtlk.ko", "insmod /tmp/x.ko",
                  "insmod /lib/modules/mtlk.ko", "insmod /etc/x.ko", "insmod /lib/iwlwav/mtlkroot.ko /lib/iwlwav/mtlk.ko",
                  "insmod /lib/iwlwav/mtlk.ko; reboot", "insmod /lib/iwlwav/mtlk.ko || reboot"):
            self.ok(not check_linux_line(c, mods)[0], "refused even with the flag: %s" % c)
        self.ok(check_linux_line("dmesg | tail -n 5")[0] and check_linux_line("dmesg | tail -n 5", ())[0]
                and not check_linux_line("insmod /lib/iwlwav/mtlk.ko", (mods[0],))[0],
                "a read-only line needs no module, and one allowed module does not allow the other")

        class MA:
            allow_insmod = None
        self.ok(allowed_modules(MA) == (), "no --allow-insmod: no module")
        MA.allow_insmod = list(mods)
        self.ok(allowed_modules(MA) == mods, "--allow-insmod names both modules of the iwlwav driver")
        for bad in (["/etc/x.ko"], ["/lib/../etc/x.ko"], ["/lib/x.ko; reboot"], ["/lib/x.ko\nreboot"], ["/tmp/x.ko"],
                    ["x.ko"], ["/lib/iwlwav/x.ko/.."], ["/lib/iwlwav/my module.ko"]):
            MA.allow_insmod = bad
            try:
                allowed_modules(MA)
                raise AssertionError("--allow-insmod took %r" % bad)
            except SystemExit as e:
                self.ok("--allow-insmod" in str(e), "refused as a module path: %r" % bad)

        print("linux iw / iwinfo (s15; the first phy of 2026-12-24 03:18:41):")
        for c in ("iw list", "iw reg get", "iw phy", "iw dev", "iw phy phy0", "iw phy phy0 info", "iw phy phy0 channels",
                  "iw dev wlan0", "iw dev wlan0 info", "iw dev wlan0 link", "iw dev wlan0 survey", "iw dev wlan0 survey dump",
                  "iw dev wlan0 station dump", "iw dev wlan0 station get 00:11:22:33:44:55", "iw dev wlan0 get power_save",
                  "iw dev wlan0 get txpower", "iw dev wlan0-1 link", "dmesg | tail -n 3; iw dev",
                  "iw dev wlan0 link | grep -c Not connected", "timeout 10 iw dev wlan0 station dump",
                  "iwinfo", "iwinfo wlan0", "iwinfo wlan0 info"):
            self.ok(check_linux_line(c)[0], "allowed: %s" % c)
        for c in ("iw", "iw dev wlan0 scan", "iw dev wlan0 scan trigger", "iw dev wlan0 scan passive", "iw dev wlan0 scan flush",
                  "iw dev wlan0 connect x", "iw dev wlan0 disconnect", "iw dev wlan0 set power_save on",
                  "iw phy phy0 set txpower auto", "iw dev wlan0 interface add mon0 type monitor",
                  "iw dev wlan0 interface del wlan0", "iw dev wlan0 del", "iw wlan0 scan", "iw reg set CN",
                  "iw dev wlan0 station del 00:11:22:33:44:55", "iw dev wlan0 station get", "iw dev wlan0 station get xx",
                  "iw dev wlan0 station get 0:11:22:33:44:55", "iw phy /etc/passwd info", "iw /etc/passwd",
                  "iw dev wlan0 ibss leave", "iw dev wlan0 mesh leave", "iw event", "iw dev wlan0 action",
                  "iw dev wlan0 mgmt", "iw phy phy0 info; reboot", "iw dev wlan0 get ../x", "iw dev wlan0 get x y",
                  "iw dev /sys/class/net/wlan0 link", "iw list | reboot", "iw dev wlan0 link > /tmp/x",
                  "iwinfo wlan0 scan", "iwinfo wlan0 scanresults", "iwinfo wlan0 country", "iwinfo wlan0 txpower",
                  "iwinfo wlan0 info extra", "iwinfo /etc/passwd", "iwinfo wlan0 info; iwinfo wlan0 scan"):
            self.ok(not check_linux_line(c)[0], "refused: %s" % c)

        print("linux dropbearkey (2026-12-26; the host key check of the way back reads a key's public part):")
        KEY = "/etc/dropbear/dropbear_ed25519_host_key"
        for c in ("dropbearkey -y -f " + KEY, "dropbearkey -y -f /etc/dropbear/dropbear_rsa_host_key",
                  "dropbearkey -y -f /etc/dropbear/dropbear_ecdsa_host_key"):
            self.ok(check_linux_line(c)[0], "allowed: %s" % c)
        for c in ("dropbearkey", "dropbearkey -y", "dropbearkey -y -f", "dropbearkey -f " + KEY, "dropbearkey -t ed25519 -f " + KEY,
                  "dropbearkey -t ed25519 -s 2048 -f " + KEY, "dropbearkey -y -f " + KEY + " -s 2048",
                  "dropbearkey -y -f " + KEY + ".pub", "dropbearkey -y -f /etc/dropbear/authorized_keys",
                  "dropbearkey -y -f /etc/dropbear/../shadow", "dropbearkey -y -f /tmp/../etc/dropbear/dropbear_ed25519_host_key",
                  "dropbearkey -y -f /tmp/dropbear_ed25519_host_key", "dropbearkey -y -f /etc/openssh/key",
                  "dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key; reboot",
                  "dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key > /tmp/x",
                  "dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key && dropbearkey -f /etc/dropbear/x_host_key",
                  "dropbearkey -f " + KEY + " && dropbearkey -y -f " + KEY, "dropbearkey -y -f /etc/dropbear/dropbear_*_host_key",
                  "dropbearkey -y -f /etc/dropbear/dropbear_${X}_host_key", "dropbearkey -y -f /etc/dropbear/dropbear_a_b_host_key",
                  "dropbearkey -y " + KEY + " -f", "dropbearkey -f -y " + KEY, "dropbearkey -y -f -f " + KEY,
                  "dropbearkey -y -f " + KEY + " " + KEY):
            self.ok(not check_linux_line(c)[0], "refused: %s" % c)
        hk = [l for _, l in script_commands(HERE / "scripts" / "2h-dropbear-hostkey.txt")]
        self.ok(len(hk) == 1 and check_linux_line(hk[0])[0] and hk[0] == "dropbearkey -y -f " + KEY,
                "the one line of 2h-dropbear-hostkey.txt is that form and passes the Linux read-only whitelist")
        # the check made without it on the real board (2026-12-26 10:25): the image keeps no .pub file, the old line
        # read one - 'cat: can't open ...: No such file or directory'

        print("linux firmware hashes (s15, --allow-fw-hash; review 18b: a file of the overlay can shadow the squashfs):")
        fw = ("/lib/firmware/PSD0.bin", "/lib/firmware/ap_ram_gen6b_wrx_600b_real_phy.bin")
        for c in ("sha256sum /lib/firmware/PSD0.bin",
                  "sha256sum /lib/firmware/PSD0.bin /lib/firmware/ap_ram_gen6b_wrx_600b_real_phy.bin",
                  "md5sum /lib/firmware/PSD0.bin",
                  "timeout 120 sha256sum /lib/firmware/ap_ram_gen6b_wrx_600b_real_phy.bin",
                  "sha256sum /lib/firmware/PSD0.bin | cut -c 1-16"):
            self.ok(check_linux_line(c, (), fw)[0] and not check_linux_line(c)[0], "allowed only with the flag: %s" % c)
        for c in ("cat /lib/firmware/PSD0.bin", "hexdump -C /lib/firmware/PSD0.bin", "hexdump -n 16 /lib/firmware/PSD0.bin",
                  "sha256sum /lib/firmware/cal_wlan0.bin", "sha256sum /lib/firmware", "ls /lib/firmware",
                  "ls /lib/firmware/PSD0.bin", "sha256sum /lib/firmware/PSD0.bin /dev/mtd8ro",
                  "sha256sum /lib/firmware/PSD0.bin; cat /lib/firmware/PSD0.bin",
                  "sha256sum /lib/firmware/PSD0.bin; hexdump /lib/firmware/PSD0.bin",
                  "dd if=/lib/firmware/PSD0.bin | hexdump -C", "dd if=/lib/firmware/PSD0.bin bs=1 count=4 | hexdump -C",
                  "timeout 5 cat /lib/firmware/PSD0.bin", "sha256sum /lib/firmware/../PSD0.bin"):
            self.ok(not check_linux_line(c, (), fw)[0], "refused even with the flag: %s" % c)
        self.ok(not check_linux_line("sha256sum /lib/firmware/ap_ram_gen6b_wrx_600b_real_phy.bin", (), (fw[0],))[0]
                and check_linux_line("sha256sum /lib/firmware/PSD0.bin", (), (fw[0],))[0],
                "one allowed file does not allow the other")
        self.ok(not check_linux_line("sha256sum /lib/iwlwav/mtlk.ko", (), fw)[0]
                and check_linux_line("sha256sum /lib/iwlwav/mtlk.ko", mods)[0]
                and not check_linux_line("sha256sum /lib/firmware/PSD0.bin", mods)[0],
                "a module file and a firmware file are each allowed by their own flag only")

        class FA:
            allow_fw_hash = None
        self.ok(allowed_fw_files(FA) == (), "no --allow-fw-hash: no firmware file")
        FA.allow_fw_hash = ["PSD0.bin", "ap_ram_gen6b_wrx_600b_real_phy.bin"]
        self.ok(allowed_fw_files(FA) == fw, "--allow-fw-hash names two files under /lib/firmware")
        FA.allow_fw_hash = ["regulatory.db"]
        self.ok(allowed_fw_files(FA) == ("/lib/firmware/regulatory.db",), "the regulatory database is a file name too")
        for bad in (["/lib/firmware/PSD0.bin"], ["PSD0.txt"], ["../x.bin"], ["PSD0.bin; reboot"], ["x/y.bin"], [".bin"],
                    ["a" * 70 + ".bin"], ["my file.bin"], ["regulatory.db\n"], ["lib/firmware/PSD0.bin"], ["/PSD0.bin"]):
            FA.allow_fw_hash = bad
            try:
                allowed_fw_files(FA)
                raise AssertionError("--allow-fw-hash took %r" % bad)
            except SystemExit as e:
                self.ok("--allow-fw-hash" in str(e), "refused as a firmware file name: %r" % bad)

        print("linux read-only runner:")
        class LA:
            activate, boot_wait, timeout = False, 3, 3
            activate_quiet = 0.3
            selfcheck_wait = 0            # these images have no boot-time self-check: do not wait for one
            sync_attempts, sync_timeout = 2, 1.0
        script = tmp / "lx.txt"
        script.write_text("# read-only\ncat /proc/mtd\ndmesg | tail -n 3\ntest 1 = 2\nuname -a\n", encoding="utf-8")
        LA.activate, LA.script = True, script

        ins = tmp / "insmod.txt"
        ins.write_text("sha256sum /lib/iwlwav/mtlkroot.ko\ninsmod /lib/iwlwav/mtlkroot.ko\n", encoding="utf-8")

        class IA:
            activate, boot_wait, timeout = True, 3, 3
            sync_attempts, sync_timeout, selfcheck_wait = 2, 1.0, 0
            allow_insmod = ["/lib/iwlwav/mtlkroot.ko"]
        IA.script = ins
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-insmod", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, IA) and dev.commands[-1].startswith("insmod /lib/iwlwav/mtlkroot.ko;"),
                "with --allow-insmod the script hashes the module and loads it")
        log.close()
        IA.allow_insmod = None
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-insmod-off", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_linux(console, log, IA) and dev.commands == ['echo "__E2628_SYNC__"'],
                "without --allow-insmod nothing of that script is sent (not even the hash line)")
        log.close()
        IA.allow_insmod = ["/lib/iwlwav/mtlk.ko"]
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-insmod-other", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_linux(console, log, IA) and dev.commands == ['echo "__E2628_SYNC__"'],
                "a module other than the allowed one stops the script before anything of it is sent")
        log.close()

        fws = tmp / "fwhash.txt"
        fws.write_text("sha256sum /lib/firmware/PSD0.bin\n", encoding="utf-8")
        class WA:
            activate, boot_wait, timeout = True, 3, 3
            sync_attempts, sync_timeout, selfcheck_wait = 2, 1.0, 0
            allow_insmod = None
            allow_fw_hash = ["PSD0.bin"]
        WA.script = fws
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-fwhash", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, WA) and dev.commands[-1].startswith("sha256sum /lib/firmware/PSD0.bin;"),
                "(s15) with --allow-fw-hash the script hashes the firmware file")
        log.close()
        WA.allow_fw_hash = None
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-fwhash-off", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_linux(console, log, WA) and dev.commands == ['echo "__E2628_SYNC__"'],
                "(s15) without --allow-fw-hash nothing of that script is sent")
        log.close()
        dev = FakeLinux(slow_on="cat")
        dev.start()
        log = Logger(tmp, "selftest-linux", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "a checked script runs after the console is activated")
        self.ok(dev.activated and dev.enters == 1, "exactly one Enter was sent, after the 'press Enter' line")
        self.ok(dev.commands[0] == 'echo "__E2628_SYNC__"', "the shell is synced with the token line first")
        bodies = [FakeLinux.SENTINEL.match(c).group(1) for c in dev.commands[1:]]
        self.ok(bodies == ["cat /proc/mtd", "dmesg | tail -n 3", "test 1 = 2", "uname -a"], "commands arrive in order")
        self.ok(all(FakeLinux.SENTINEL.match(c) for c in dev.commands[1:]), "every command carries the completion sentinel")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok("line 2 finished with status 0" in text and "line 4 finished with status 1" in text,
                "each line's exit status is reported, numbered like the script file")
        self.ok(text.index("__E2628_DONE_2__:0") < text.index(">>> sent: dmesg | tail -n 3"),
                "the next line waits for the real completion, not for the echo of the command")
        log.close()

        # (s13) the board on 2026-12-23 22:46: the shell had answered while the kernel's console was still
        # writing the driver's lines, and the line typed next was lost. Nothing goes out before the quiet.
        dev = FakeLinux(burst_after="cat", burst_lines=8, burst_gap=0.1)
        dev.start()
        log = Logger(tmp, "selftest-linux-burst", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "a script runs although the kernel keeps printing after a line's status")
        self.ok(dev.lost == [], "nothing was typed while the console was writing (%d chunk(s) lost)" % len(dev.lost))
        after = [t for c, t in dev.arrivals if c.startswith("dmesg | tail -n 3;")]
        gap = after[0] - dev.burst_done_at if after and dev.burst_done_at else -1.0
        self.ok(len(after) == 1 and gap >= 0.4,
                "the line after the burst went out only once the console was quiet (%.2f s after its last line)" % gap)
        self.ok("kept printing" not in log.txt_path.read_text(encoding="utf-8"),
                "a burst of 0.8 s is waited out without a note")
        log.close()
        LA.line_quiet_limit = 0.2
        dev = FakeLinux(burst_after="cat", burst_lines=10, burst_gap=0.1)
        dev.start()
        log = Logger(tmp, "selftest-linux-burst-long", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        try:
            do_linux(console, log, LA)
            raise AssertionError("the run went on although the console never went quiet")
        except SystemExit as e:
            self.ok("the console kept printing for 0.2 s after line 2" in str(e) and "nothing else will be sent" in str(e),
                    "a console that does not go quiet: the run stops at the limit and says so")
        self.ok(dev.lost == [] and not any(c.startswith("dmesg | tail -n 3;") for c, t in dev.arrivals),
                "(s14) the line that would have been typed into the burst was not sent at all (%d chunk(s) lost)" % len(dev.lost))
        log.close()
        del LA.line_quiet_limit

        # the real board (2026-12-21 23:20:03) printed the prompt cut by two kernel lines
        cut = ("Please press Enter to act[    3.955905] random: crng init done\r\n"
               "ivate this conso[    3.960918] procd: - init -\r\nle.\r\n")
        self.ok(LINUX_ASK not in cut and LINUX_ASK in without_kernel_messages(cut),
                "the first real boot's prompt is whole only after the kernel lines are removed")
        dev = FakeLinux(cut_prompt=True, kernel_noise=True)
        dev.start()
        log = Logger(tmp, "selftest-linux-cut", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "the console is activated although kernel lines cut into the prompt")
        self.ok(dev.activated and dev.enters == 1, "exactly one Enter was sent for the cut prompt")
        self.ok("line 4 finished with status 1" in log.txt_path.read_text(encoding="utf-8"),
                "the completion sentinel is found although a kernel line cuts into it")
        log.close()

        # the fourth review asked for three more: the sync token cut, the tag cut in its middle,
        # and the reverse case - a kernel line that carries marker-shaped text must not count
        dev = FakeLinux(cut_sync=True, noise_midtag=True)
        dev.start()
        log = Logger(tmp, "selftest-linux-sync-cut", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "the sync token is found although a kernel line cuts into it")
        self.ok(len(dev.commands) == 5 and all(FakeLinux.SENTINEL.match(c) for c in dev.commands[1:]),
                "after the cut sync the script still ran line by line (sync, then 4 lines)")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok("line 2 finished with status 0" in text and "line 4 finished with status 1" in text,
                "a tag cut in its middle is still recognised")
        log.close()

        dev = FakeLinux(hang_on="dmesg", noise_marker=True)
        dev.start()
        log = Logger(tmp, "selftest-linux-fake-marker", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        try:
            do_linux(console, log, LA)
            raise AssertionError("marker-shaped kernel text was taken for a completion")
        except SystemExit as e:
            self.ok("no completion" in str(e),
                    "the reverse case: a kernel line carrying marker-shaped text is not a completion")
        self.ok(len(dev.commands) == 3 and all("uname" not in c for c in dev.commands),
                "nothing was sent after the command whose only 'completion' was kernel text")
        log.close()

        # image 20261222e keeps writing a report to the console for some seconds after its prompt
        # line; the Enter must not go out while those lines are still coming
        dev = FakeLinux(report_lines=8, report_gap=0.15)
        dev.start()
        log = Logger(tmp, "selftest-linux-report", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "the script runs on an image that prints a report after its prompt")
        # judged by the tool's own log: the Enter must come a full quiet period after the last report
        # line had reached the tool (the fake's clock and the tool's drift apart when the machine is busy)
        stamps = re.findall(r"^\[[^\]]*\+ *([\d.]+)\] (.*)$", log.txt_path.read_text(encoding="utf-8"), re.M)
        last_line = max(float(t) for t, line in stamps if "fake report line" in line)
        enter = min(float(t) for t, line in stamps if line.startswith(">>> sent: Enter"))
        self.ok(enter - last_line >= LA.activate_quiet - 0.05,
                "the Enter went out only once the report had been quiet at the tool's input (%.2f s after its last line)"
                % (enter - last_line))
        log.close()

        # the self-check of image 20261222e starts after the prompt line (the one-shot script runs first):
        # Enter waits for the end of its first report; the second report only comes when no shell
        # answers, and then the tool stays for it
        LA.selfcheck_wait = 10
        dev = FakeLinux(report_lines=4, report_gap=0.1, selfcheck=1, selfcheck_wait=1.5)
        dev.start()
        log = Logger(tmp, "selftest-linux-selfcheck", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "the script runs on an image whose self-check starts after its prompt")
        self.ok(dev.report1_done_at is not None and dev.enter_at is not None and dev.enter_at >= dev.report1_done_at,
                "Enter went out only after 'e2628-selfcheck: report 1 done'")
        self.ok(dev.finished_at is None, "no second report once a shell answered")
        self.ok("waiting up to 10 s for the end of its first report" in log.txt_path.read_text(encoding="utf-8"),
                "the wait is logged")
        log.close()
        LA.selfcheck_wait, LA.sync_attempts, LA.sync_timeout = 6, 2, 1.0
        dev = FakeLinux(selfcheck=1, ignore_enter=True, selfcheck_wait=0.8)
        dev.start()
        log = Logger(tmp, "selftest-linux-selfcheck-deaf", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        t0 = time.monotonic()
        self.ok(not do_linux(console, log, LA) and dev.enter_at is not None and not dev.activated,
                "keys that nothing answers: no script is sent")
        text = log.txt_path.read_text(encoding="utf-8")
        self.ok(dev.finished_at is not None and dev.finished_at > dev.enter_at and time.monotonic() - t0 >= dev.finished_at - t0,
                "the tool stayed for the second report, which came after its keys")
        self.ok("e2628-selfcheck: report 2" in text and "e2628-selfcheck: finished" in text,
                "the second report and the last line are in the log")
        self.ok("no shell answered" in text and "staying up to 6 s" in text, "both are said in the log")
        log.close()
        LA.selfcheck_wait = 1.5
        dev = FakeLinux(selfcheck=2)
        dev.start()
        log = Logger(tmp, "selftest-linux-selfcheck-hang", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "a first report that never ends does not block the checks for good")
        self.ok("did not end within 1.5 s" in log.txt_path.read_text(encoding="utf-8"), "giving up on the first report is logged")
        log.close()
        LA.selfcheck_wait = 0.8
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-linux-noselfcheck", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, LA), "an image without the self-check goes on after the wait")
        self.ok("no boot-time self-check seen within 0.8 s" in log.txt_path.read_text(encoding="utf-8"),
                "the absent self-check is logged with its wait")
        log.close()
        LA.selfcheck_wait = 0

        dev = FakeLinux(never_ask=True)
        dev.start()
        log = Logger(tmp, "selftest-linux-panic", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_linux(console, log, LA), "an image that never asks for Enter gets nothing")
        self.ok(dev.commands == [] and dev.enters == 0, "nothing at all was sent to a dead image")
        log.close()

        dev = FakeLinux(hang_on="dmesg")
        dev.start()
        log = Logger(tmp, "selftest-linux-hang", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        try:
            do_linux(console, log, LA)
            raise AssertionError("a command that never finishes was not detected")
        except SystemExit as e:
            self.ok("no completion" in str(e) and "'dmesg | tail -n 3'" in str(e), "a command without a sentinel stops the run")
        self.ok(len(dev.commands) == 3 and all("uname" not in c for c in dev.commands), "nothing was sent after the stuck command")
        log.close()

        bad = tmp / "lx-bad.txt"
        bad.write_text("cat /proc/mtd\nreboot\n", encoding="utf-8")
        LA.script = bad
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-linux-bad", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_linux(console, log, LA), "a script with a refused line does not run")
        self.ok([c for c in dev.commands if c != 'echo "__E2628_SYNC__"'] == [], "none of it was sent (only the sync line)")
        log.close()

        prepared = list(script_commands(HERE / "scripts" / "20-linux-readonly.txt"))
        self.ok(len(prepared) >= 8 and all(check_linux_line(line)[0] for _, line in prepared),
                "the prepared read-only check script passes the whitelist (%d lines)" % len(prepared))
        # the Linux whitelist must not widen the U-Boot one and the other way round
        self.ok(not check_line("cat /proc/mtd")[0] and not check_linux_line("printenv")[0],
                "the two whitelists are separate: 'cat' is no U-Boot command, 'printenv' no Linux one")

        print("permanent install scripts (E2628-R11):")
        def passes_flags(name, boot=False, flash=False, erase=False, header=False):
            return all(check_line(line, boot, flash, erase, header)[0] for _, line in script_commands(HERE / "scripts" / name))
        self.ok(not passes_flags("30-write-slotb-body.txt") and not passes_flags("30-write-slotb-body.txt", erase=True)
                and passes_flags("30-write-slotb-body.txt", flash=True),
                "the slot write script needs --allow-flash (not --allow-erase) and then passes")
        self.ok(not passes_flags("31-trial-boot-slotb.txt") and passes_flags("31-trial-boot-slotb.txt", boot=True),
                "the trial boot script needs --allow-boot and then passes")
        self.ok(not passes_flags("32-write-header.txt", flash=True) and not passes_flags("32-write-header.txt", header=True)
                and passes_flags("32-write-header.txt", erase=True, header=True),
                "the header script needs both --allow-erase and --allow-header and then passes")
        self.ok(not passes_flags("33-reset.txt") and passes_flags("33-reset.txt", boot=True), "the reset script needs --allow-boot")
        prepared = list(script_commands(HERE / "scripts" / "21-linux-system-readonly.txt"))
        self.ok(len(prepared) >= 20 and all(check_linux_line(line)[0] for _, line in prepared),
                "the system image's read-only check script passes the whitelist (%d lines)" % len(prepared))
        for name, size, script_name in (("slot-body.bin", 0x1520000, "30-write-slotb-body.txt"), ("version-header-block.bin", 0x20000, "32-write-header.txt")):
            path = HERE / "tftp-root" / name
            text = (HERE / "scripts" / script_name).read_text(encoding="utf-8")
            self.ok(path.exists() and path.stat().st_size == size and hashlib.sha256(path.read_bytes()).hexdigest() in text
                    and "%d" % size in text,
                    "%s is served with the size and sha256 that %s quotes" % (name, script_name))
        body = [line for _, line in script_commands(HERE / "scripts" / "30-write-slotb-body.txt")]
        self.ok(body[-2:] == ["nand read 0x44000000 0x2500000 0x1520000", "cmp.b 0x42000000 0x44000000 0x1520000"]
                and "nand bad" in body and body.index("nand bad") < body.index("nand erase 0x2500000 0x1520000")
                and body.index("nand write 0x42000000 0x2500000 0x1520000") < body.index("nand read 0x44000000 0x2500000 0x1520000")
                and not any("boot" in c or "reset" in c or "0x3a20000" in c for c in body),
                "the slot write script: bad blocks before the erase, read-back and comparison after the write, no boot, no header")
        header = [line for _, line in script_commands(HERE / "scripts" / "32-write-header.txt")]
        self.ok(header[-5:] == ["nand erase 0x3a20000 0x20000", "nand write 0x42000000 0x3a20000 0x20000",
                                "nand read 0x44000000 0x3a20000 0x20000", "cmp.b 0x42000000 0x44000000 0x20000",
                                "nand dump 0x3a20000"]
                and not any("boot" in c or "reset" in c or "0x2500000" in c for c in header),
                "the header script: erase, write, read the whole block back and compare it, read the page; no boot, no slot body")
        trial = [line for _, line in script_commands(HERE / "scripts" / "31-trial-boot-slotb.txt")]
        self.ok(trial == ["nand read 0x42000000 0x2500000 0x340000", "md 0x42000000 0x40", "bootm 0x42000020"],
                "the trial boot script: read the kernel area, show its first bytes, boot the uImage behind the slot marker; writes nothing")

        def fake_run(script, expect, flash=False, boot=False, erase=False, header=False, overlay=False, **fake):
            dev = FakeUBoot(b"secretpw", start_in_boot=True, **fake)
            dev.start()
            lg = Logger(tmp, "selftest-install", [])
            con = Console(PipeTransport(dev.to_dev, dev.from_dev), lg)
            self.ok(do_enter(con, lg, b"secretpw", 10), "the shell is reached for %s" % Path(script).name)

            class A:
                pass
            A.script, A.expect_tftp_size, A.timeout, A.tftp_timeout = Path(script), expect, 3, 5
            A.allow_erase, A.allow_header, A.allow_boot, A.allow_flash = erase, header, boot, flash
            A.allow_overlay = overlay
            out = {"dev": dev, "log": lg}
            try:
                out["done"] = do_run(con, lg, A, boot, flash)
            except SystemExit as e:
                out["stop"] = str(e)
            lg.close()
            return out
        S = HERE / "scripts"
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True)
        self.ok(r.get("done") is True and r["dev"].commands[-1].startswith("cmp.b")
                and r["dev"].commands.index("bdinfo") < [i for i, c in enumerate(r["dev"].commands) if c.startswith("tftp")][0],
                "the slot write runs to the comparison, and bdinfo was asked before the download")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, sp_start=0x43600000)
        self.ok("stack" in r.get("stop", "") and not any(c.startswith("tftp") for c in r["dev"].commands),
                "a download that would reach U-Boot's stack is refused before it starts")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, sp_start=0x45000000)
        self.ok("read-back" in r.get("stop", "") and any(c.startswith("nand write") for c in r["dev"].commands)
                and not any(c.startswith("nand read") for c in r["dev"].commands),
                "a read-back that would reach the stack is refused after the write, before the read")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, bad_blocks=(0x2540000,))
        self.ok("bad blocks" in r.get("stop", "") and not any(c.startswith("nand erase") for c in r["dev"].commands),
                "a bad block in the list stops the run before the erase")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, cmp_diff=True)
        self.ok("comparison" in r.get("stop", "") and "done" not in r, "a comparison with a difference stops the run")
        r = fake_run(S / "32-write-header.txt", 131072, erase=True, header=True)
        self.ok(r.get("done") is True and r["dev"].commands[-5:] == ["nand write 0x42000000 0x3a20000 0x20000",
                "bdinfo", "nand read 0x44000000 0x3a20000 0x20000", "cmp.b 0x42000000 0x44000000 0x20000",
                "nand dump 0x3a20000"],
                "the header script runs: erase, write, the RAM check, read the block back, compare it, read the page")
        r = fake_run(S / "32-write-header.txt", 131072, erase=True, header=True, cmp_diff=True)
        self.ok("comparison" in r.get("stop", "") and "done" not in r and r["dev"].commands[-1].startswith("cmp.b"),
                "a version header block that does not read back as written stops the script before it is called done")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, skip_bad=True)
        self.ok("bad block" in r.get("stop", "") and not any(c.startswith("nand read") for c in r["dev"].commands)
                and any(c.startswith("nand write") for c in r["dev"].commands),
                "a slot write that reports a skipped bad block stops the run after the write, before the read-back")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, flash_says="")
        self.ok("did not end" in r.get("stop", "") and not any(c.startswith("nand write") for c in r["dev"].commands),
                "an erase that does not end with OK stops the run before anything is written")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, flash_says="ERROR\r\n")
        self.ok("ERROR" in r.get("stop", "") and not any(c.startswith("nand write") for c in r["dev"].commands),
                "an erase that ends with ERROR stops the run before anything is written")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True,
                     flash_says="<nand_erase,1>!break, offset 0x3a20000 >= mtdPartsize + mtdpartoffset 0x3a20000\r\n")
        self.ok("break, offset" in r.get("stop", ""), "the vendor erase code's own messages stop the run")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, relocaddr=0x47E00000)
        self.ok("bdinfo says" in r.get("stop", "") and not any(c.startswith("tftp") for c in r["dev"].commands),
                "a U-Boot whose code is not at 0x4ff83000: no large transfer until the tool is checked against it")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, relocaddr=0x4FF83000, sp_start=0x4F542F30)
        self.ok(r.get("done") is True and r["dev"].commands[-1].startswith("cmp.b"),
                "the bdinfo values of the board (2026-12-23): code 0x4ff83000, stack 0x4f542f30 - the download and the "
                "read-back pass the RAM check")
        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, sp_start=0x4FF83010)
        self.ok("stack starts" in r.get("stop", "") and not any(c.startswith("tftp") for c in r["dev"].commands),
                "a stack inside U-Boot's code: an unknown layout, nothing large is transferred")
        lg = Logger(tmp, "selftest-settle", [])
        con = Console(PipeTransport(queue.Queue(), queue.Queue()), lg)
        con.opened = time.monotonic()
        t0 = time.monotonic()
        settle(con, lg, 0.4)
        self.ok(time.monotonic() - t0 >= 0.4 and "SysRq" in lg.txt_path.read_text(encoding="utf-8"),
                "settle waits out the serial SysRq window of a freshly opened port, and says so")
        con.opened = time.monotonic() - 10
        t0 = time.monotonic()
        settle(con, lg, 5.0)
        self.ok(time.monotonic() - t0 < 0.3, "settle does not wait once the window has passed")
        (tmp / "upper.txt").write_text("NAND READ 0x44000000 0x2500000 0x1520000\n"
                                       "cmp.b 0x42000000 0x44000000 0x1520000\n", encoding="utf-8")
        r = fake_run(tmp / "upper.txt", None, sp_start=0x45000000)
        self.ok("read-back" in r.get("stop", "") and not any(c.lower().startswith("nand read") for c in r["dev"].commands),
                "the RAM check of a read-back also covers an upper-case spelling that the gate lets through")
        lg.close()
        r = fake_run(S / "31-trial-boot-slotb.txt", None, boot=True, sp_start=0x42300000)
        self.ok("stack" in r.get("stop", "") and not any(c.startswith("nand read") for c in r["dev"].commands),
                "a kernel-area read that would reach the stack is refused: the RAM check covers reads to 0x42000000 too")
        r = fake_run(S / "31-trial-boot-slotb.txt", None, boot=True)
        self.ok(r["dev"].commands[-1] == "bootm 0x42000020", "the trial boot reads the kernel area and boots the uImage behind the marker")

        r = fake_run(S / "30-write-slotb-body.txt", 22151168, flash=True, sp_start=0)
        self.ok("stack" in r.get("stop", "") and not any(c.startswith("tftp") for c in r["dev"].commands),
                "a bdinfo that does not say where U-Boot's stack is refuses the download too")

        print("argument sets (every attribute a handler reads is one the command line defines for that subcommand):")
        import inspect

        def read_attrs(func):
            return set(re.findall(r"args\.([A-Za-z_]\w*)", inspect.getsource(func)))
        common = ["--password-file", str(tmp / "bootmode-pass.txt")]
        # the handlers and the helpers they hand args to: 'enter --shell' stopped with an
        # AttributeError on the board's console because send_command's attributes were not held here
        helpers = (send_command, command_timeout, ram_limit, check_autostart, open_console)
        for cmd, funcs, argv in (("capture", (open_console,), ["--port", "COMX", "--seconds", "1"]),
                                  ("enter", (do_shell,) + helpers + (password_for,), ["--port", "COMX", "--shell"] + common),
                                  ("run", (do_run,) + helpers, ["--port", "COMX", "--script", str(S / "00-triage-install.txt")]),
                                  ("shell", (do_shell,) + helpers, ["--port", "COMX"]),
                                  ("linux-run", (do_linux, open_console), ["--port", "COMX", "--script", str(S / "00-triage-install.txt")]),
                                  ("reboot-enter", (do_reboot_enter, open_console, password_for), ["--port", "COMX"] + common),
                                  ("set-password", (do_set_password,), list(common)),
                                  ("verify-password", (do_verify_password,), common + ["--image", str(tmp / "no-image.bin")])):
            ns = build_parser().parse_args([cmd] + argv)
            need = set()
            for f in funcs:
                need |= read_attrs(f)
            need -= {"sp_start"}                         # ram_limit sets this one at run time, from bdinfo
            if cmd == "capture":
                need |= {"seconds"}                       # main() reads it itself
            if cmd == "enter":
                need |= {"wait", "resume", "shell", "allow_boot", "password_file"}
            missing = sorted(need - set(vars(ns)))
            self.ok(not missing, "%s: %s" % (cmd, ("all %d attributes defined" % len(need)) if not missing
                                              else "the handler reads %s, which the command line does not define" % missing))
        self.ok(not hasattr(build_parser().parse_args(["reboot-enter", "--port", "COMX"]), "password"),
                "'reboot-enter' has no 'password' attribute: the one the handler read on the board on 2026-12-23 06:56")
        for cmd, argv in (("linux-run", ["--port", "COMX", "--script", str(S / "22-pci-list.txt")]),
                          ("check-script", ["--script", str(S / "22-pci-list.txt"), "--linux"])):
            ns = build_parser().parse_args([cmd] + argv)
            self.ok(hasattr(ns, "allow_insmod") and ns.allow_insmod is None, "%s defines --allow-insmod, off by default" % cmd)
            self.ok(hasattr(ns, "allow_fw_hash") and ns.allow_fw_hash is None, "%s defines --allow-fw-hash, off by default" % cmd)
        ns = build_parser().parse_args(["linux-run", "--port", "COMX", "--script", str(S / "22-pci-list.txt"),
                                        "--allow-insmod", "/lib/iwlwav/mtlkroot.ko", "--allow-insmod", "/lib/iwlwav/mtlk.ko"])
        self.ok(allowed_modules(ns) == ("/lib/iwlwav/mtlkroot.ko", "/lib/iwlwav/mtlk.ko"), "one --allow-insmod per module file")
        ns = build_parser().parse_args(["check-script", "--script", str(S / "22-pci-list.txt"), "--linux",
                                        "--allow-fw-hash", "PSD0.bin"])
        self.ok(allowed_fw_files(ns) == ("/lib/firmware/PSD0.bin",), "check-script takes --allow-fw-hash too")
        self.ok(not hasattr(build_parser().parse_args(["run", "--port", "COMX", "--script", str(S / "33-reset.txt")]),
                            "allow_fw_hash"), "'run' has no --allow-fw-hash")
        ns = build_parser().parse_args(["run", "--port", "COMX", "--script", str(S / "33-reset.txt"), "--then-script",
                                        str(S / "22-pci-list.txt")])
        self.ok(not hasattr(ns, "allow_insmod"), "'run' has no --allow-insmod: a --then-script never loads a module")

        print("reboot-enter (E2628-R11: back to U-Boot from the running image, without a start of the vendor firmware):")
        (tmp / "bootmode-pass.txt").write_bytes(b"secretpw\r\n")

        def reboot_run(allow_boot, ub_kw=None):
            dev = FakeLinuxThenUBoot(b"secretpw", ub_kw=ub_kw)
            dev.start()
            lg = Logger(tmp, "selftest-reboot", [b"secretpw"])
            con = Console(PipeTransport(dev.to_dev, dev.from_dev), lg)
            con.send(b"\r\n", "Enter (activate the console)")
            time.sleep(0.8)

            # the command line as main() gets it - a hand-made set here once hid a missing attribute
            A = build_parser().parse_args(
                ["reboot-enter", "--port", "COMX", "--password-file", str(tmp / "bootmode-pass.txt"), "--wait", "20"]
                + (["--allow-boot"] if allow_boot else []))
            A.timeout = 5                      # for the printenv that follows; not read by do_reboot_enter
            out = {"dev": dev, "log": lg, "con": con, "A": A}
            try:
                out["done"] = do_reboot_enter(con, lg, A, password_for(A))
            except SystemExit as e:
                out["stop"] = str(e)
            return out
        r = reboot_run(False)
        self.ok(r.get("done") is False and not r["dev"].commands and r["dev"].ub is None,
                "without --allow-boot nothing is sent, not even the sync line")
        r["log"].close()
        r = reboot_run(True)
        ub = r["dev"].ub
        self.ok(r.get("done") is True and "stop" not in r and ub is not None and ub.entered
                and r["dev"].commands.count("reboot") == 1,
                "'reboot' was sent once and U-Boot's shell was reached through the 3 s window")
        if ub is not None and ub.entered:
            send_command(r["con"], r["log"], r["A"], "printenv", False, False)
            self.ok(ub.commands[-1] == "printenv" and ub.commands.count("printenv autostart") == 0,
                    "afterwards it is U-Boot's prompt that takes commands")
        r["log"].close()
        r = reboot_run(True, ub_kw={"ignore_key": True})
        self.ok(r.get("done") is False and r["dev"].ub is not None and r["dev"].ub.booted
                and r["dev"].commands.count("reboot") == 1,
                "a window U-Boot does not react in ends with 'not reached', said so (the image is not asked again)")
        r["log"].close()

        # (2026-12-26 04:12, review 38) the router at U-Boot's prompt ALREADY (a Part B that stopped in 2b, 2c or
        # 3; the window catcher): one empty line, and nothing else - this U-Boot has 'echo', so the sync line
        # would be answered and 'reboot' typed into U-Boot.
        ub = FakeUBootAtPrompt(b"secretpw")
        ub.start()
        lg = Logger(tmp, "selftest-atprompt", [b"secretpw"])
        con = Console(PipeTransport(ub.to_dev, ub.from_dev), lg)
        A = build_parser().parse_args(
            ["reboot-enter", "--port", "COMX", "--password-file", str(tmp / "bootmode-pass.txt"), "--wait", "3",
             "--allow-boot"])
        done = do_reboot_enter(con, lg, A, password_for(A))
        self.ok(done is False and ub.commands == [""] and ub.entered and not ub.booted,
                "at U-Boot's prompt already: the empty line alone - no sync line, no 'reboot', no window waited for")
        self.ok("U-Boot's prompt answered the empty line" in lg.txt_path.read_text(encoding="utf-8")
                and "'reboot' sent" not in lg.txt_path.read_text(encoding="utf-8"),
                "the log says the router is at U-Boot's prompt already and that nothing was sent")
        lg.close()
        ub = FakeUBootAtPrompt(b"secretpw")
        ub.start()
        lg = Logger(tmp, "selftest-atprompt-echo", [b"secretpw"])
        con = Console(PipeTransport(ub.to_dev, ub.from_dev), lg)
        time.sleep(0.5)
        self.ok(linux_sync(con, lg, attempts=1, timeout=3),
                "without the guard the sync line IS answered there (U-Boot's echo; the real table's entry 15)")
        mark = con.mark()
        con.send(b"reboot\r", "reboot")
        time.sleep(0.8)
        self.ok(ub.commands[-1] == "reboot" and "Unknown command 'reboot' - try 'help'" in con.since(mark),
                "and 'reboot' typed into U-Boot is an unknown command there (the real table has reset, not reboot)")
        lg.close()

        print("the overlay partition (E2628-R11: rootfs_data behind the version header):")
        for c in ("nand erase 0x3a40000 0x8c0000", "nand erase 0x3a40000 0x20000"):
            self.ok(not check_line(c)[0] and not check_line(c, allow_flash=True)[0] and not check_line(c, allow_erase=True)[0]
                    and check_line(c, allow_overlay=True)[2] == {"overlay"},
                    "rootfs_data can be erased only with --allow-overlay: %s" % c)
        self.ok(not check_line("nand write 0x42000000 0x3a40000 0x20000")[0]
                and check_line("nand write 0x42000000 0x3a40000 0x20000", allow_overlay=True)[2] == {"overlay"},
                "the overlay marker block can be written only with --allow-overlay")
        for c in ("nand erase 0x3a40000 0x40000", "nand erase 0x3a60000 0x20000", "nand erase 0x3a40000 0x8e0000",
                  "nand write 0x42000000 0x3a40000 0x40000", "nand write 0x42000000 0x3a60000 0x20000",
                  "nand write 0x42000000 0x3a20000 0x8c0000", "nand write 0x44000000 0x3a40000 0x20000"):
            self.ok(not check_line(c, allow_overlay=True)[0]
                    and not check_line(c, allow_overlay=True, allow_flash=True, allow_header=True)[0],
                    "refused even with --allow-overlay: %s" % c)
        self.ok(not check_line("nand erase 0x3a40000 0x8c0000; bootm 0x42000020", allow_overlay=True)[0]
                and check_line("nand erase 0x3a40000 0x8c0000; bootm 0x42000020", allow_overlay=True, allow_boot=True)[0],
                "a chain is refused as a whole while one part of it lacks its flag (erase of rootfs_data, then bootm)")

        def passes_overlay(name):
            return all(check_line(line, False, False, False, False, True)[0]
                       for _, line in script_commands(HERE / "scripts" / name))

        def needs_overlay(name, last):
            cmds = [line for _, line in script_commands(HERE / "scripts" / name)]
            return bool(cmds) and not all(check_line(line)[0] for line in cmds) \
                and passes_overlay(name) and (last is None or cmds[-1] == last)
        blank = [line for _, line in script_commands(HERE / "scripts" / "30b-check-rootfs-data.txt")]
        self.ok(len(blank) >= 8 and all(check_line(line)[0] for line in blank) and blank[-1] == "cmp.b 0x42000000 0x44000000 0x8c0000"
                and blank.index("nand read 0x44000000 0x3a40000 0x8c0000") < blank.index("cmp.b 0x42000000 0x44000000 0x8c0000"),
                "the blank check of rootfs_data passes with no flag: it downloads, reads back and compares, and writes nothing")
        self.ok(needs_overlay("30c-erase-rootfs-data.txt", "nand dump 0x3a40000"),
                "the erase script of rootfs_data needs --allow-overlay and then passes")
        marker = [line for _, line in script_commands(HERE / "scripts" / "30d-write-overlay-marker.txt")]
        self.ok(needs_overlay("30d-write-overlay-marker.txt", "nand dump 0x3a40000")
                and marker.index("nand erase 0x3a40000 0x20000") < marker.index("nand write 0x42000000 0x3a40000 0x20000")
                < marker.index("cmp.b 0x42000000 0x44000000 0x20000")
                and not any("boot" in c or "reset" in c or "0x3a20000" in c or "0x2500000" in c for c in marker),
                "the marker script: erase, write, read back and compare the one block; no boot, no version header, no slot body")
        for name, size, script_name in (("rootfs-data-blank.bin", 0x8c0000, "30b-check-rootfs-data.txt"),
                                        ("overlay-marker-block.bin", 0x20000, "30d-write-overlay-marker.txt")):
            path = HERE / "tftp-root" / name
            text = (HERE / "scripts" / script_name).read_text(encoding="utf-8")
            self.ok(path.exists() and path.stat().st_size == size and hashlib.sha256(path.read_bytes()).hexdigest() in text
                    and "%d" % size in text,
                    "%s is served with the size and sha256 that %s quotes" % (name, script_name))
        r = fake_run(S / "30b-check-rootfs-data.txt", 9175040)
        self.ok(r.get("done") is True and r["dev"].commands[-4:] == ["nand dump 0x3a40000", "nand dump 0x3a60000",
                "nand dump 0x42e0000", "cmp.b 0x42000000 0x44000000 0x8c0000"],
                "the blank check runs to the comparison without any flag")
        r = fake_run(S / "30b-check-rootfs-data.txt", 9175040, cmp_diff=True)
        self.ok("comparison" in r.get("stop", "") and "done" not in r, "a rootfs_data that is not empty stops the blank check")
        r = fake_run(S / "30c-erase-rootfs-data.txt", None, overlay=True)
        self.ok(r.get("done") is True and r["dev"].commands[-2:] == ["nand erase 0x3a40000 0x8c0000", "nand dump 0x3a40000"],
                "the erase script sends exactly its two lines with --allow-overlay")
        r = fake_run(S / "30d-write-overlay-marker.txt", 131072, overlay=True)
        sent = r["dev"].commands if "dev" in r else []
        self.ok(r.get("done") is True and sent[-4:] == ["bdinfo", "nand read 0x44000000 0x3a40000 0x20000",
                "cmp.b 0x42000000 0x44000000 0x20000", "nand dump 0x3a40000"]
                and sent.index("nand erase 0x3a40000 0x20000") < sent.index("nand write 0x42000000 0x3a40000 0x20000")
                < sent.index("bdinfo"),
                "the marker script runs: erase, write, the RAM check, read back, compare, read the page")

        print("prepared U-Boot scripts:")
        def passes(name, boot=False, erase=False):
            return all(check_line(line, boot, False, erase)[0] for _, line in script_commands(HERE / "scripts" / name))
        self.ok(passes("01-triage.txt") and passes("02-ramboot-prep.txt"),
                "the triage and the download scripts pass with no extra flag")
        self.ok(not passes("03-ramboot.txt") and passes("03-ramboot.txt", boot=True),
                "the boot script needs --allow-boot and then passes")
        self.ok(not passes("10-erase-slotb-header-uboot.txt") and passes("10-erase-slotb-header-uboot.txt", erase=True),
                "the header erase script needs --allow-erase and then passes")

        print("run with --then-script:")
        class RA:
            selfcheck_wait = 0
            timeout, tftp_timeout, expect_tftp_size, allow_erase, then_script, boot_wait, after_seconds =                 3, 5, None, False, script, 3, 0
        RA.script = tmp / "boot.txt"
        RA.script.write_text("printenv\nbootm 0x42000000\n", encoding="utf-8")
        dev = FakeBootThenLinux()
        dev.start()
        log = Logger(tmp, "selftest-then", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_run(console, log, RA, True, False), "one run goes from U-Boot through bootm into the read-only checks")
        self.ok(dev.activated and dev.enters == 1, "the console was activated once, after bootm")
        self.ok("Verifying Checksum ... OK" in log.txt_path.read_text(encoding="utf-8"),
                "U-Boot's own checksum verdict on the image is recorded")
        bodies = [FakeLinux.SENTINEL.match(c).group(1) for c in dev.commands if FakeLinux.SENTINEL.match(c)]
        self.ok(bodies == ["cat /proc/mtd", "dmesg | tail -n 3", "test 1 = 2", "uname -a"], "the read-only script ran inside the image")
        plain = [c for c in dev.commands if not FakeLinux.SENTINEL.match(c)]
        self.ok(plain[:4] == ["", "printenv", "bootm 0x42000000", 'echo "__E2628_SYNC__"'],
                "U-Boot saw the empty sync line, printenv and bootm, in that order")
        log.close()

        RA.then_script = bad
        dev = FakeBootThenLinux()
        dev.start()
        log = Logger(tmp, "selftest-then-bad", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(not do_run(console, log, RA, True, False), "a refused --then-script stops the run before bootm")
        self.ok([c for c in dev.commands if c] == [], "with a bad follow-up script not even printenv is sent")
        log.close()
        RA.then_script = script
        dev = FakeBootThenLinux(bad_crc=True)
        dev.start()
        log = Logger(tmp, "selftest-then-badcrc", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        try:
            do_run(console, log, RA, True, False)
            raise AssertionError("a rejected image was not detected")
        except SystemExit as e:
            self.ok("rejected the image" in str(e), "an image U-Boot rejects (Bad Data CRC) stops the run")
        self.ok(not dev.activated and dev.enters == 0 and len(dev.commands) == 3,
                "nothing follows a rejected image: no Enter, no read-only line")
        log.close()
        RA.then_script = None
        dev = FakeUBoot(b"secretpw", bad_crc=True)
        dev.start()
        log = Logger(tmp, "selftest-bootm-badcrc", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10), "the shell is reached for the bootm test")
        class BA:
            timeout, tftp_timeout, expect_tftp_size = 3, 3, None
        try:
            send_command(console, log, BA, "bootm 0x42000000", True, False)
            raise AssertionError("Bad Data CRC was not detected")
        except SystemExit as e:
            self.ok("rejected the image" in str(e), "bootm on a corrupted download stops the session with a clear reason")
        log.close()

        print("reset with --then-script (33-reset.txt, the step after the version header):")
        class RR:
            selfcheck_wait = 0
            timeout, tftp_timeout, expect_tftp_size, allow_erase, then_script, boot_wait, after_seconds =                 3, 5, None, False, script, 3, 0
            port = "COMX"
        RR.script = S / "33-reset.txt"
        dev = FakeResetThenLinux()
        dev.start()
        log = Logger(tmp, "selftest-reset-then", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_run(console, log, RR, True, False),
                "one run goes from 'reset' through the bootloader's own start into the read-only checks")
        self.ok(dev.activated and dev.enters == 1, "the console was activated once, after the bootloader's start")
        bodies = [FakeLinux.SENTINEL.match(c).group(1) for c in dev.commands if FakeLinux.SENTINEL.match(c)]
        self.ok(bodies == ["cat /proc/mtd", "dmesg | tail -n 3", "test 1 = 2", "uname -a"], "the read-only script ran inside the image")
        plain = [c for c in dev.commands if not FakeLinux.SENTINEL.match(c)]
        self.ok(plain == ["", "reset", 'echo "__E2628_SYNC__"'],
                "U-Boot saw the empty sync line and 'reset'; between 'reset' and the image's shell the tool sent "
                "nothing else (%r)" % plain)
        self.ok("verify fs success" in log.txt_path.read_text(encoding="utf-8"),
                "the bootloader's own verdicts, printed after 'reset', are recorded")
        log.close()

        print("a tftp that reports no byte count:")
        class TA:
            timeout, tftp_timeout, expect_tftp_size, allow_erase = 3, 5, 5, False
        dev = FakeUBoot(b"secretpw", tftp_fail=True)
        dev.start()
        log = Logger(tmp, "selftest-tftpfail", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10), "the shell is reached for the tftp failure test")
        for expect in (5, None):
            TA.expect_tftp_size = expect
            try:
                send_command(console, log, TA, "tftp 0x42000000 ramboot.uImage", True, False)
                raise AssertionError("a tftp without 'Bytes transferred' was not detected")
            except SystemExit as e:
                self.ok("no 'Bytes transferred'" in str(e), "a tftp without the 'Bytes transferred' line stops the "
                                                             "session (expected size %s)" % expect)
        log.close()
        class TB:
            selfcheck_wait = 0
            timeout, tftp_timeout, expect_tftp_size, allow_erase, then_script, boot_wait, after_seconds =                 3, 5, 5, False, script, 3, 0
        TB.script = tmp / "tftp-boot.txt"
        TB.script.write_text("tftp 0x42000000 ramboot.uImage\nbootm 0x42000000\n", encoding="utf-8")
        dev = FakeBootThenLinux(tftp_fail=True)
        dev.start()
        log = Logger(tmp, "selftest-then-tftpfail", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        try:
            do_run(console, log, TB, True, False)
            raise AssertionError("bootm followed a failed download")
        except SystemExit as e:
            self.ok("no 'Bytes transferred'" in str(e), "the RAM-boot script stops at the failed download")
        self.ok([c for c in dev.commands if c] == ["printenv autostart", "tftp 0x42000000 ramboot.uImage"],
                "after a failed download neither bootm nor Enter is sent")
        log.close()

        print("ping and Enter:")
        class TP:
            timeout, tftp_timeout, expect_tftp_size, allow_erase, then_script, boot_wait, after_seconds =                 3, 5, 5, False, None, 3, 0
            port = "COM9"
        TP.script = tmp / "ping-then-tftp.txt"
        TP.script.write_text("setenv ipaddr 192.168.5.1\nping 192.168.5.2\ntftp 0x42000000 ramboot.uImage\n",
                             encoding="utf-8")
        dev = FakeUBoot(b"secretpw", ping_fail=True)
        dev.start()
        log = Logger(tmp, "selftest-pingfail", [b"secretpw"])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_enter(console, log, b"secretpw", 10), "the shell is reached for the ping failure test")
        try:
            do_run(console, log, TP, True, False)
            raise AssertionError("an unanswered ping did not stop the script")
        except SystemExit as e:
            self.ok("ping was not answered" in str(e), "an unanswered ping stops the script")
        self.ok(not any(c.startswith("tftp") for c in dev.commands), "after an unanswered ping no tftp is sent")
        log.close()

        class TL:
            activate, boot_wait, timeout = True, 3, 3
            selfcheck_wait, sync_attempts, sync_timeout, activate_quiet = 0, 2, 1.0, 0.3
        TL.script = tmp / "lx-enter.txt"
        TL.script.write_text("cat /proc/version\n", encoding="utf-8")
        dev = FakeLinux()
        dev.start()
        log = Logger(tmp, "selftest-enterkeys", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        self.ok(do_linux(console, log, TL) and dev.enter_keys == b"\r\n",
                "the console is activated with CR and LF (got %r)" % (dev.enter_keys,))
        log.close()

        print("a password typed at run time:")
        dev = FakeUBoot(b"secretpw", late_stray=True)
        dev.start()
        log = Logger(tmp, "selftest-typed", [])
        console = Console(PipeTransport(dev.to_dev, dev.from_dev), log)
        real_getpass = getpass.getpass
        getpass.getpass = lambda *a, **k: "secretpw"
        try:
            reached = do_enter(console, log, None, 10)
        finally:
            getpass.getpass = real_getpass
        log.close()
        self.ok(reached and dev.entered and dev.password_lines >= 2, "the typed password reaches the shell after the stray-key retry")
        raw, txt = log.raw_path.read_bytes(), log.txt_path.read_text(encoding="utf-8")
        self.ok(b"secretpw" not in raw and "secretpw" not in txt,
                "a typed password is in neither log, although U-Boot echoed it in clear")
        self.ok(b"1********" in raw and "input passwd = <masked>" in txt,
                "the clear echo of the typed password is masked (stars in the raw log, <masked> in the text log)")

        log = Logger(tmp, "selftest-addsecret", [])
        log.rx(b"U-Boot 2013.04\r\n")
        log.add_secret(b"latepw")                  # known before it is sent for the first time ...
        log.rx(b"cspboot:1455 passwd is error,input passwd = la")
        log.note("a note while half of the echo is on the line")
        log.add_secret(b"other")                   # ... and masked when the echo comes back in two reads
        log.rx(b"tepw\r\nplain\r\n")
        log.close()
        raw, txt = log.raw_path.read_bytes(), log.txt_path.read_text(encoding="utf-8")
        self.ok(b"latepw" not in raw and "latepw" not in txt and b"******" in raw and b"plain" in raw
                and "input passwd = <masked>" in txt, "a secret added after the logger was built is masked in both logs")
        print("all %d self-tests passed%s" % (self.n, (
            "; %d not conclusive, the machine was busy:" % len(self.skipped) + " | ".join(self.skipped))
            if self.skipped else ""))

    @staticmethod
    def tftp_get_slow(port, name, slow_block, delay):
        """Like tftp_get, but the ACK of block `slow_block` goes out `delay` seconds late. A block that comes
        again meanwhile (the server waited a second and sent it again) is acknowledged again, not counted."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        out, blk = bytearray(), 0
        try:
            s.sendto(struct.pack("!H", 1) + name + b"\0octet\0", ("127.0.0.1", port))
            while True:
                pkt, peer = s.recvfrom(2048)
                op, val = struct.unpack("!HH", pkt[:4])
                if op == 5:
                    return None
                if val == blk:
                    s.sendto(struct.pack("!HH", 4, blk), peer)
                    continue
                if val == slow_block:
                    time.sleep(delay)
                out += pkt[4:]
                blk = val
                s.sendto(struct.pack("!HH", 4, blk), peer)
                if len(pkt) - 4 < 512:
                    return bytes(out)
        except socket.timeout:
            return None
        finally:
            s.close()

    @staticmethod
    def tftp_get_silent(port, name, events):
        """Sends the RRQ and takes the first block, then answers nothing. True once the server logged that it
        gave up (events is the server's log)."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            s.sendto(struct.pack("!H", 1) + name + b"\0octet\0", ("127.0.0.1", port))
            pkt, _peer = s.recvfrom(2048)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if any("gave up" in e for e in events):
                    return struct.unpack("!H", pkt[:2])[0] == 3
                time.sleep(0.05)
            return False
        except socket.timeout:
            return False
        finally:
            s.close()

    @staticmethod
    def tftp_get(port, name, blksize=None):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        out, blk = bytearray(), 0
        opts = b"blksize\0%d\0" % blksize if blksize else b""
        try:
            s.sendto(struct.pack("!H", 1) + name + b"\0octet\0" + opts, ("127.0.0.1", port))
            while True:
                pkt, peer = s.recvfrom(2048)
                op, val = struct.unpack("!HH", pkt[:4])
                if op == 5:
                    return None
                if op == 6:                      # OACK
                    s.sendto(struct.pack("!HH", 4, 0), peer)
                    continue
                out += pkt[4:]
                blk = val
                s.sendto(struct.pack("!HH", 4, blk), peer)
                if len(pkt) - 4 < (blksize or 512):
                    return bytes(out)
        except socket.timeout:
            return None
        finally:
            s.close()


# --------------------------------------------------------------------------- cli

def add_serial_args(parser):
    parser.add_argument("--out", type=Path, default=HERE / "logs", help="log directory (default: %(default)s)")
    parser.add_argument("--port", required=True, help="COM port, see 'ports'")
    parser.add_argument("--baud", type=int, default=BAUD)


def build_parser():
    """the command line of the tool; the self-test takes its argument sets from it"""
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ports", help="list serial ports")
    sub.add_parser("selftest", help="offline self-test")

    q = sub.add_parser("capture", help="log only; nothing is ever sent")
    add_serial_args(q)
    q.add_argument("--seconds", type=float, default=120)

    q = sub.add_parser("enter", help="automate the key presses that reach the U-Boot shell")
    add_serial_args(q)
    q.add_argument("--password-file", type=Path, default=HERE / "bootmode-pass.txt")
    q.add_argument("--wait", type=float, default=120, help="seconds to wait for the power-on banner")
    q.add_argument("--shell", action="store_true", help="continue into the interactive console")
    q.add_argument("--resume", action="store_true",
                   help="U-Boot is in boot mode already (serial-boot-enter.py --uboot-test saw cspboot:1442): "
                        "go on from the password prompt; nothing is sent to the boot window")
    q.add_argument("--allow-boot", action="store_true", help="for the console after --shell")
    # the console after --shell goes through send_command like run and shell do; without these three
    # it stopped with an AttributeError on the first tftp (review 12)
    q.add_argument("--timeout", type=float, default=20)
    q.add_argument("--tftp-timeout", type=float, default=180)
    q.add_argument("--expect-tftp-size", type=int, help="abort if a tftp transfers another byte count (a tftp that reports no byte count always aborts)")

    for name, help_ in (("run", "send a checked command script"), ("shell", "interactive console")):
        q = sub.add_parser(name, help=help_)
        add_serial_args(q)
        q.add_argument("--timeout", type=float, default=20)
        q.add_argument("--tftp-timeout", type=float, default=180)
        q.add_argument("--expect-tftp-size", type=int, help="abort if a tftp transfers another byte count (a tftp that reports no byte count always aborts)")
        q.add_argument("--allow-boot", action="store_true", help="permit bootm/bootz/bootk/reset")
        q.add_argument("--allow-flash", action="store_true",
                       help="permit 'nand write' and block-aligned 'nand erase' inside slot B (kernel and rootfs area)")
        q.add_argument("--allow-erase", action="store_true", help="permit 'nand erase 0x3a20000 0x20000'")
        q.add_argument("--allow-header", action="store_true",
                       help="permit 'nand write 0x42000000 0x3a20000 0x20000' (the slot-B version header block, written last)")
        q.add_argument("--allow-overlay", action="store_true",
                       help="permit 'nand erase 0x3a40000 0x8c0000' or '... 0x20000' (rootfs_data, the overlay "
                            "partition behind the version header) and 'nand write 0x42000000 0x3a40000 0x20000' "
                            "(its first block, the jffs2 end-of-filesystem marker)")
        if name == "run":
            q.add_argument("--script", type=Path, required=True)
            q.add_argument("--then-script", type=Path,
                           help="after the boot command of this run: wait for the booted image's console, "
                                "press Enter and run this read-only script inside it (linux-run rules)")
            q.add_argument("--boot-wait", type=float, default=240,
                           help="seconds to wait for the image's 'press Enter' line (with --then-script)")
            q.add_argument("--selfcheck-wait", type=float, default=90,
                           help="with --then-script: limit for each wait on the image's boot-time self-check "
                                "before Enter - for its first line and for 'report 1 done' (0 = do not wait)")
            q.add_argument("--after-seconds", type=float, default=960,
                           help="with --then-script: keep logging this long after the checks, to record the "
                                "image's own reboot (0 = stop)")

    q = sub.add_parser("reboot-enter", help="inside the running image: 'reboot', then the key presses that "
                                                 "reach the U-Boot shell")
    add_serial_args(q)
    q.add_argument("--password-file", type=Path, default=HERE / "bootmode-pass.txt")
    q.add_argument("--wait", type=float, default=60, help="seconds to wait for the boot-mode banner after the restart")
    q.add_argument("--allow-boot", action="store_true", help="permit the 'reboot' (nothing is sent without it)")

    q = sub.add_parser("tftp", help="read-only TFTP server")
    q.add_argument("--root", type=Path, required=True, help="directory holding the image to serve")
    q.add_argument("--bind", required=True, help="address to serve on, e.g. 192.168.5.2")
    q.add_argument("--port", type=int, default=69)

    q = sub.add_parser("linux-run", help="read-only checks inside the booted image (insmod only with --allow-insmod)")
    add_serial_args(q)
    q.add_argument("--script", type=Path, required=True)
    q.add_argument("--timeout", type=float, default=20, help="seconds to wait for one command to finish")
    q.add_argument("--activate", action="store_true",
                   help="wait for the image's 'press Enter to activate this console' line and press Enter")
    q.add_argument("--boot-wait", type=float, default=240, help="seconds to wait for that line")
    q.add_argument("--selfcheck-wait", type=float, default=90,
                   help="limit for each wait on the image's boot-time self-check before Enter - for its first line "
                        "and for 'report 1 done' (0 = do not wait)")
    q.add_argument("--allow-insmod", action="append", metavar="MODULE",
                   help="a module file under /lib the script may load with 'insmod <file>' (and hash first); "
                        "one --allow-insmod per file. Without it the gate refuses every insmod")
    q.add_argument("--allow-fw-hash", action="append", metavar="FILE",
                   help="a file under /lib/firmware the script may hash (sha256sum / md5sum of it, nothing else; "
                        "one --allow-fw-hash per file name). Without it the gate refuses every file there")

    q = sub.add_parser("check-script", help="offline script check")
    q.add_argument("--script", type=Path, required=True)
    q.add_argument("--allow-boot", action="store_true")
    q.add_argument("--allow-flash", action="store_true")
    q.add_argument("--allow-erase", action="store_true", help="permit 'nand erase 0x3a20000 0x20000'")
    q.add_argument("--allow-header", action="store_true",
                   help="permit 'nand write 0x42000000 0x3a20000 0x20000' (the slot-B version header block, written last)")
    q.add_argument("--allow-overlay", action="store_true",
                   help="permit 'nand erase 0x3a40000 0x8c0000' or '... 0x20000' (rootfs_data, the overlay "
                        "partition) and 'nand write 0x42000000 0x3a40000 0x20000' (its first block)")
    q.add_argument("--linux", action="store_true", help="check against the Linux read-only whitelist (for linux-run)")
    q.add_argument("--allow-insmod", action="append", metavar="MODULE", help="as with linux-run")
    q.add_argument("--allow-fw-hash", action="append", metavar="FILE", help="as with linux-run")

    q = sub.add_parser("set-password", help="store the boot-mode password (typed, not echoed)")
    q.add_argument("--password-file", type=Path, default=HERE / "bootmode-pass.txt")

    q = sub.add_parser("verify-password", help="compare the stored password with U-Boot's digest")
    q.add_argument("--password-file", type=Path, default=HERE / "bootmode-pass.txt")
    q.add_argument("--image", type=Path, default=DEFAULT_IMAGE)

    return p


def password_for(args):
    """the boot-mode password of a subcommand that needs one and whose --password-file exists, else None"""
    return read_password(args.password_file) \
        if args.cmd in ("enter", "reboot-enter") and args.password_file.exists() else None


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args()

    if args.cmd == "ports":
        try:
            from serial.tools import list_ports
        except ImportError:
            raise SystemExit("pyserial is missing in this Python - use the venv: uart\\.venv\\Scripts\\python.exe")
        found = sorted(list_ports.comports(), key=lambda c: c.device)
        for c in found:
            print("%-8s  %s  %s" % (c.device, c.description or "", c.hwid or ""))
        if not found:
            print("no serial ports found")

    elif args.cmd == "selftest":
        import tempfile
        with tempfile.TemporaryDirectory(prefix="e2628-selftest-", ignore_cleanup_errors=True) as d:
            Selftest().run(Path(d))

    elif args.cmd == "check-script":
        bad = 0
        for n, line in script_commands(args.script):
            if args.linux:
                ok, reason = check_linux_line(line, allowed_modules(args), allowed_fw_files(args))
            else:
                ok, reason, _ = check_line(line, args.allow_boot, args.allow_flash, args.allow_erase, args.allow_header,
                                          args.allow_overlay)
            print("%-7s line %2d  %s  (%s)" % ("allow" if ok else "REFUSE", n, line, reason))
            bad += not ok
        sys.exit(1 if bad else 0)

    elif args.cmd == "set-password":
        do_set_password(args)

    elif args.cmd == "verify-password":
        sys.exit(0 if do_verify_password(args) else 1)

    elif args.cmd == "tftp":
        server = TftpServer(args.root, args.bind, args.port)
        try:
            server.serve_forever(print)
        except KeyboardInterrupt:
            server.stop.set()
            print("tftp server stopped")

    elif args.cmd in ("capture", "enter", "run", "shell", "linux-run", "reboot-enter"):
        # U-Boot echoes a refused boot-mode password in clear: the logger has to know it, or the
        # raw log would keep it
        password = password_for(args)
        console, log = open_console(args, args.cmd, [password] if password else ())
        rc = 0
        try:
            if args.cmd == "capture":
                log.note("capture only: this session never sends anything. Ctrl+C stops.")
                console.thread.join(args.seconds)
                if console.err:          # the reader thread gave up: the recording is shorter than asked for
                    log.note("capture ended early - serial port failed: %s" % console.err)
                    rc = 1
            elif args.cmd == "enter":
                if not do_enter(console, log, password, args.wait, args.resume):
                    rc = 1
                elif args.shell:
                    do_shell(console, log, args, args.allow_boot, False)
            elif args.cmd == "run":
                rc = 0 if do_run(console, log, args, args.allow_boot, args.allow_flash) else 1
            elif args.cmd == "shell":
                do_shell(console, log, args, args.allow_boot, args.allow_flash)
            elif args.cmd == "reboot-enter":
                rc = 0 if do_reboot_enter(console, log, args, password) else 1
            elif args.cmd == "linux-run":
                rc = 0 if do_linux(console, log, args) else 1
        except KeyboardInterrupt:
            print()
            log.note("stopped by Ctrl+C")
        except SystemExit as e:
            print()
            log.note("stopped: %s" % e)
            rc = 1
        finally:
            console.t.close()                # the reader stops first, then the log closes
            log.close()
        sys.exit(rc)


if __name__ == "__main__":
    main()
