#!/usr/bin/env bash
# Check that rir keeps an agent alive in tmux, with a stand-in for the agent. Run it in a throwaway container, from the top folder:
#   docker run --rm -v "$PWD":/v:ro ubuntu:24.04 bash /v/lab/test_rir_tmux.sh
[ -f /.dockerenv ] || { echo "Only in a container: it adds accounts and replaces rir" >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive; (apt-get update -q; apt-get install -y -q --no-install-recommends tmux sudo python3 procps) >/tmp/apt.log 2>&1 || { tail -3 /tmp/apt.log; exit 1; }
tmux -V
n=0; bad=0; ok() { n=$((n+1)); if eval "$2" >/tmp/o 2>&1; then echo "ok   $1"; else bad=$((bad+1)); echo "FAIL $1: $(tail -3 /tmp/o)"; fi; }
useradd -m -s /bin/bash ann; mkdir -p /etc/rir; cp /v/sift/tmux.conf /etc/rir/; install -m 755 /v/sift/rir /usr/local/bin/rir
# stand-in for rir-enter: same answers to check and stop, and a fake agent that ticks
cat > /usr/local/sbin/rir-enter <<'F'
#!/bin/bash
up() { [ -f /run/a ] && kill -0 $(cat /run/a) 2>/dev/null; }
case ${1:-} in
stop) up && kill $(cat /run/a); echo "Your agent is stopped."; exit 0;;
check) up && exit 3; [ ! -f /run/nomount ] || { echo "/evidence isn't connected" >&2; exit 2; }; exit 0;; esac
if [ "${1:-}" = crash ]; then echo boom; exit 7; fi
if [ "${1:-}" = -p ]; then echo "printed $*"; exit 0; fi
echo $$ > /run/a; printf '%s|' "$@" > /run/args; echo "TERM=$TERM" > /run/term; i=0; while :; do i=$((i+1)); echo "tick $i"; echo $i > /run/tick; sleep 0.3; done
F
chmod 755 /usr/local/sbin/rir-enter; echo 'ALL ALL=(root) NOPASSWD: /usr/local/sbin/rir-enter' > /etc/sudoers.d/rir
cat > /tmp/term.py <<'F'
"""Open rir in a real terminal, wait, then cut the terminal off as a dropped connection would."""
import os, pty, sys, time, select, fcntl, termios, struct
secs, keys, args = float(sys.argv[1]), sys.argv[2], sys.argv[3:]
pid, fd = pty.fork()
if pid == 0: os.execvp("runuser", ["runuser", "-u", "ann", "--", "env", "HOME=/home/ann", "TERM=" + os.environ.get("T", "xterm-256color"), *os.environ.get("E", "").split(), "rir", *args])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0)); end, out, sent = time.time() + secs, b"", False
while time.time() < end:
    if keys and not sent and time.time() > end - secs / 2: os.write(fd, keys.encode().decode("unicode_escape").encode()); sent = True
    if select.select([fd], [], [], 0.1)[0]:
        try: out += os.read(fd, 65536)
        except OSError: break
os.close(fd); sys.stdout.write(out.decode("utf-8", "replace"))
F
R() { python3 /tmp/term.py "$@"; }; U() { runuser -u ann -- "$@"; }; tick() { cat /run/tick; }
moving() { a=$(tick); sleep 1; [ "$(tick)" -gt "$a" ]; }
touch /run/nomount; ok "a problem is shown in the plain terminal, no tmux" "R 2 '' | grep -q \"isn't connected\" && ! U tmux -L rir ls"; rm /run/nomount
ok "starts in tmux and shows the hint" "R 2 '' --continue 'two words' > /tmp/s; grep -q 'tick' /tmp/s && grep -q 'leaves your agent running' /tmp/s"
ok "terminal cut off: agent goes on" "moving"
ok "arguments arrive unchanged" "[ \"\$(cat /run/args)\" = '--continue|two words|' ]"
ok "agent sees a tmux terminal" "grep -q tmux-256color /run/term"
p=$(cat /run/a); ok "rir comes back to the same agent" "R 2 '' > /tmp/s; grep -q tick /tmp/s && [ \$(cat /run/a) = $p ]"
ok "Ctrl-b d leaves it running" "R 2 '\\x02d' | grep -q detached && moving"
ok "from inside another tmux" "E='TMUX=/tmp/tmux-1/default,1,0' R 2 '' | grep -q tick"
ok "from inside its own tmux: refused" "E='TMUX=/tmp/tmux-1/rir,1,0' R 2 '' | grep -q 'already in'"
ok "unknown terminal type" "T=xterm-nosuch R 2 '' | grep -q tick"
ok "rir stop ends the agent and tmux" "U rir stop; sleep 0.5; ! kill -0 $p && ! U tmux -L rir ls"
ok "a crash stays on screen, then rir starts fresh" "R 2 '' crash > /tmp/s; grep -q boom /tmp/s && grep -q 'exit code 7' /tmp/s && R 2 '' | grep -q tick && moving"
ok "killed by an administrator, rir starts fresh" "kill \$(cat /run/a); sleep 0.5; R 2 '' | grep -q tick && moving"
U rir stop >/dev/null
ok "print mode and pipes stay out of tmux" "R 2 '' -p hello | grep -q 'printed -p hello' && [ \"\$(echo | U rir -p x)\" = 'printed -p x' ] && ! U tmux -L rir ls"
ok "evidence text can't set the clipboard" "R 2 '' >/dev/null; [ \"\$(U tmux -L rir show -sv set-clipboard)\" = external ] && [ \"\$(U tmux -L rir show -gv allow-passthrough 2>/dev/null || echo off)\" = off ]"
U rir stop >/dev/null; mv /usr/bin/tmux /usr/bin/tmux.off; ok "without tmux: says so and still starts" "R 2 '' > /tmp/s; grep -q 'tmux is missing' /tmp/s && grep -q tick /tmp/s"
echo "$n checks, $bad failed"
[ $bad = 0 ]
