#!/usr/bin/env bash
#
# ShadowPulse: a first look at a Linux machine after an incident.
#
# It saves what disappears first, looks for the usual signs of a break in and
# writes a report, with a SHA-256 for every file it kept.
#
# Ali AlEnezi, https://github.com/SiteQ8/ShadowPulse
# MIT licence

# There is no "set -e" on purpose: one missing command, or one search that finds
# nothing, must not stop the rest of the collection.
set -uo pipefail
umask 077

VERSION="1.0.2"
HOSTNAME=$(hostname 2>/dev/null || echo "unknown")
DATE_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
CASE_NAME="case-$(date +"%Y%m%d-%H%M%S")"
CASE_DIR="/var/shadowpulse/${CASE_NAME}"

F_LEVEL=(); F_TITLE=(); F_DETAIL=(); F_FIX=()
CRITICAL_COUNT=0; HIGH_COUNT=0; MEDIUM_COUNT=0
MODULE_COUNT=0
QUIET=false; NO_REPORT=false

if [[ -t 1 ]]; then
    R=$'\033[0;31m'; G=$'\033[0;32m'; Y=$'\033[0;33m'; N=$'\033[0m'; BOLD=$'\033[1m'
else
    R=''; G=''; Y=''; N=''; BOLD=''
fi

# ---------------------------------------------------------------- output

count_lines() { if [[ -z "$1" ]]; then echo 0; else wc -l <<< "$1"; fi; }

log_info() { $QUIET || printf '  %s\n' "$1"; }
log_data() { $QUIET || printf '  %s\n' "$1"; }
log_pass() { $QUIET || printf '  %s%s%s\n' "$G" "$1" "$N"; }
section()  { MODULE_COUNT=$((MODULE_COUNT + 1)); $QUIET || printf '\n%s%s%s\n' "$BOLD" "$1" "$N"; }

add_finding() {
    local level="$1" title="$2" detail fix="${4:-}" colour="$R" more=""
    # names and commands from the machine may carry terminal codes
    detail=$(tr -d '\000-\010\013-\037\177' <<< "$3" | tr -s ' \t' ' ' | sed 's/^ //')
    (( $(count_lines "$detail") > 1 )) && more=" (and $(($(count_lines "$detail") - 1)) more)"
    F_LEVEL+=("$level"); F_TITLE+=("$title"); F_DETAIL+=("$detail"); F_FIX+=("$fix")
    case "$level" in
        CRITICAL) CRITICAL_COUNT=$((CRITICAL_COUNT + 1)) ;;
        HIGH)     HIGH_COUNT=$((HIGH_COUNT + 1)) ;;
        MEDIUM)   MEDIUM_COUNT=$((MEDIUM_COUNT + 1)); colour="$Y" ;;
    esac
    printf '  %s%-8s%s  %s: %s%s\n' "$colour" "$level" "$N" "$title" "${detail%%$'\n'*}" "$more"
}

# ---------------------------------------------------------------- evidence

# The hashes are written with paths inside the case folder, so they can still be
# checked after the folder is copied to another machine.
seal() {
    [[ -s "${EVIDENCE_DIR}/$1" ]] && (cd "$CASE_DIR" && sha256sum "evidence/$1" >> "$HASHES_FILE")
}

# The output of a command. The command is always fixed text from this file.
save_evidence() {
    eval "$2" > "${EVIDENCE_DIR}/$1" 2>/dev/null
    seal "$1"
}

# Text that is already in a variable.
save_text() {
    printf '%s\n' "$2" > "${EVIDENCE_DIR}/$1"
    seal "$1"
}

# A list of files found on the machine: their details, and their first lines when
# asked. File names on a machine under investigation can hold anything, so they
# are quoted and never reach eval.
save_files() {
    local out="${EVIDENCE_DIR}/$1" list="$2" lines="${3:-0}" f
    while IFS= read -r f; do
        printf '== %s\n' "$f"
        ls -la -- "$f"
        file -b -- "$f"
        (( lines > 0 )) && head -n "$lines" -- "$f"
        echo
    done <<< "$list" > "$out" 2>/dev/null
    seal "$1"
}

# ---------------------------------------------------------------- options

show_help() {
    cat << EOF
ShadowPulse ${VERSION}: a first look at a Linux machine after an incident

Usage: sudo ./shadowpulse.sh [options]

What to look at (everything, when none is given). This is also the order of a run,
because what disappears first has to be saved first:
  --network          Connections, DNS, ARP, routes, firewall
  --volatile         Processes, open files, kernel modules, mounts
  --persistence      Cron, systemd, shell profiles, SSH keys, ld.so.preload
  --malware          Hidden files, webshells, miners, reverse shells, SUID files
  --users            Accounts, sudo rules, sign-ins
  --logs             System, sign-in and web server logs
  --ioc              Addresses, domains, links and hashes to search for elsewhere
  --timeline         Files changed in 72 hours, sign-ins, packages
  --all              Everything

Options:
  --output DIR       Folder for the case, /var/shadowpulse if left out
  --quiet            Print the findings and the summary only
  --no-report        Do not write report.html
  --help             Show this text
  --version          Show the version

Examples:
  sudo ./shadowpulse.sh
  sudo ./shadowpulse.sh --network --volatile
  sudo ./shadowpulse.sh --malware --persistence --output /mnt/case-disk
EOF
}

RUN_ALL=true
RUN_VOLATILE=false; RUN_PERSISTENCE=false; RUN_MALWARE=false; RUN_USERS=false
RUN_NETWORK=false; RUN_LOGS=false; RUN_IOC=false; RUN_TIMELINE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)         RUN_ALL=true ;;
        --volatile)    RUN_ALL=false; RUN_VOLATILE=true ;;
        --persistence) RUN_ALL=false; RUN_PERSISTENCE=true ;;
        --malware)     RUN_ALL=false; RUN_MALWARE=true ;;
        --users)       RUN_ALL=false; RUN_USERS=true ;;
        --network)     RUN_ALL=false; RUN_NETWORK=true ;;
        --logs)        RUN_ALL=false; RUN_LOGS=true ;;
        --ioc)         RUN_ALL=false; RUN_IOC=true ;;
        --timeline)    RUN_ALL=false; RUN_TIMELINE=true ;;
        --output)      [[ -n "${2:-}" ]] || { echo "--output needs a folder" >&2; exit 1; }
                       CASE_DIR="${2%/}/${CASE_NAME}"; shift ;;
        --quiet)       QUIET=true ;;
        --no-report)   NO_REPORT=true ;;
        --help|-h)     show_help; exit 0 ;;
        --version|-v)  echo "ShadowPulse v${VERSION}"; exit 0 ;;
        *)             echo "Unknown option: $1. Try --help." >&2; exit 1 ;;
    esac
    shift
done

if $RUN_ALL; then
    RUN_VOLATILE=true; RUN_PERSISTENCE=true; RUN_MALWARE=true; RUN_USERS=true
    RUN_NETWORK=true; RUN_LOGS=true; RUN_IOC=true; RUN_TIMELINE=true
fi

if [[ $EUID -ne 0 ]]; then
    echo "ShadowPulse reads logs, accounts and processes that only root can read. Run it with sudo." >&2
    exit 1
fi

# ---------------------------------------------------------------- start

mkdir -p "$CASE_DIR/evidence" || { echo "Cannot create ${CASE_DIR}" >&2; exit 1; }
CASE_DIR=$(cd "$CASE_DIR" && pwd)
EVIDENCE_DIR="${CASE_DIR}/evidence"
HASHES_FILE="${CASE_DIR}/chain-of-custody.sha256"
REPORT_FILE="${CASE_DIR}/report.html"

{
    echo "# ShadowPulse ${VERSION}, ${DATE_ISO}"
    echo "# Machine: ${HOSTNAME}"
    echo "# Collected by: $(whoami)"
    echo "# To check: cd into this folder and run sha256sum -c chain-of-custody.sha256"
} > "$HASHES_FILE"

$QUIET || printf '%sShadowPulse %s%s\n' "$BOLD" "$VERSION" "$N"
log_info "Machine  ${HOSTNAME}, kernel $(uname -r)"
log_info "Case     ${CASE_DIR}"

save_text "system-info.txt" "$(echo "Hostname: ${HOSTNAME}"; echo "Kernel: $(uname -a)"; echo "Uptime: $(uptime)"; echo "Date: ${DATE_ISO}"; cat /etc/os-release 2>/dev/null)"

SIGNIN_LOGS=(/var/log/auth.log /var/log/secure)

# ---------------------------------------------------------------- 1. network, which closes while you look

if $RUN_NETWORK; then
section "Network"

save_evidence "netstat-all.txt" "ss -tulnap || netstat -tulnap"
save_evidence "netstat-established.txt" "ss -tnap state established"
log_data "Ports listening: $(ss -tln 2>/dev/null | awk 'NR > 1' | wc -l)"

# With a state filter ss leaves out the state column, so the other end is column 4.
save_evidence "outbound-connections.txt" "ss -tn state established | awk 'NR > 1 {print \$4}' | sort -u"
odd_ports=$(ss -tnp state established 2>/dev/null | awk 'NR > 1 {print $3 " to " $4 " " $5}' | grep -E ':(4444|5555|6666|1337|31337|8888|9999)( |$)' | head -10)
if [[ -n "$odd_ports" ]]; then
    add_finding "CRITICAL" "A connection on a port attack tools use" "$odd_ports" "Find the program behind it. These ports are common defaults of attack tools, and a few honest services use them too."
fi

save_evidence "dns-config.txt" "cat /etc/resolv.conf; echo ---; cat /etc/hosts"
other_dns=$(grep "^nameserver" /etc/resolv.conf 2>/dev/null | grep -vE '127\.|8\.8\.|1\.1\.|9\.9\.' | head -5)
if [[ -n "$other_dns" ]]; then
    add_finding "MEDIUM" "DNS server to confirm" "${other_dns//$'\n'/, }" "Correct if it is the server of your own network."
fi

save_evidence "arp-table.txt" "ip neigh show || arp -an"
save_evidence "routes.txt" "ip route show || route -n"

save_evidence "iptables.txt" "iptables -L -n -v"
save_evidence "nftables.txt" "nft list ruleset"
if ! grep -qiE 'drop|reject' "${EVIDENCE_DIR}/iptables.txt" "${EVIDENCE_DIR}/nftables.txt"; then
    add_finding "HIGH" "No firewall rule refuses anything" "Neither iptables nor nftables has a DROP or REJECT rule" "Refuse what is not needed. A firewall in front of the machine is not seen from here."
fi

save_evidence "interfaces.txt" "ip addr show"
promisc=$(ip link show 2>/dev/null | grep "PROMISC")
if [[ -n "$promisc" ]]; then
    add_finding "HIGH" "A network card listens to all traffic" "$promisc" "Packet capture and virtual machines do this. So does a sniffer."
fi

log_pass "Network done"
fi

# ---------------------------------------------------------------- 2. processes and memory, gone when a program ends

if $RUN_VOLATILE; then
section "Processes and memory"

save_evidence "processes-tree.txt" "ps auxwwf"
save_evidence "processes-full.txt" "ps -eo pid,ppid,user,uid,gid,stat,ni,vsz,rss,%cpu,%mem,wchan,tty,start,time,comm,args --sort=-%cpu"
save_evidence "process-parents.txt" "ps -eo pid,ppid,comm,args --sort=ppid"
log_data "Processes saved: $(ps -e --no-headers | wc -l)"

orphans=$(ps -eo ppid --no-headers | awk '$1 == 1' | wc -l)
if (( orphans > 20 )); then
    add_finding "MEDIUM" "Many processes under PID 1" "${orphans} processes have init or systemd as their parent" "Services are normal here. Look in process-parents.txt for anything that is not one."
fi

save_evidence "open-files.txt" "lsof -nP | head -5000"
save_evidence "deleted-files-open.txt" "lsof -nP | grep '(deleted)'"
deleted_count=$(wc -l < "${EVIDENCE_DIR}/deleted-files-open.txt")
if (( deleted_count > 0 )); then
    add_finding "HIGH" "Deleted files still open" "${deleted_count}, listed in deleted-files-open.txt" "Malware deletes its file and keeps running. So does a service after an update. Check which programs hold them."
fi

save_evidence "proc-maps-summary.txt" "for pid in \$(ps -eo pid --no-headers | head -100); do echo \"=== PID \$pid ===\"; tr '\\0' ' ' < /proc/\$pid/cmdline; echo; grep -c rwx /proc/\$pid/maps; done"

save_evidence "kernel-modules.txt" "lsmod"
save_evidence "kernel-modules-detail.txt" "cat /proc/modules"
if command -v modinfo >/dev/null; then
    unsigned_mods=$(awk '{print $1}' /proc/modules | while read -r mod; do [[ "$(modinfo "$mod" 2>/dev/null)" == *sig_id:* ]] || echo "$mod"; done)
    if [[ -n "$unsigned_mods" ]]; then
        save_text "unsigned-modules.txt" "$unsigned_mods"
        add_finding "MEDIUM" "Kernel modules without a signature" "$(count_lines "$unsigned_mods"), listed in unsigned-modules.txt" "Find out where each one came from. Drivers built on the machine are often unsigned."
    fi
fi

save_evidence "mounts.txt" "mount -l"
save_evidence "fstab.txt" "cat /etc/fstab"

save_evidence "environment.txt" "env | sort"
env_secrets=$(env | grep -ciE 'password|secret|token|key|aws_')
if (( env_secrets > 0 )); then
    add_finding "HIGH" "Secrets in the environment" "${env_secrets} in this shell, see environment.txt" "Change them if the machine was entered, and keep them in a secret store."
fi

log_pass "Processes and memory done"
fi

# ---------------------------------------------------------------- 3. what brings an intruder back

if $RUN_PERSISTENCE; then
section "Persistence"

# "nc" has to stand alone, or every rsync job would match
RISKY='curl|wget|(^|[^[:alnum:]])(nc|ncat) |python.*-c|bash.*-i|/dev/tcp|base64|eval'

save_evidence "cron-system.txt" "cat /etc/crontab; ls -la /etc/cron.*/; cat /etc/cron.d/*"
save_evidence "cron-users.txt" "cut -f1 -d: /etc/passwd | while read -r user; do echo \"=== \$user ===\"; crontab -l -u \"\$user\" || echo none; done"
cron_risky=$(cat /etc/crontab /etc/cron.d/* "${EVIDENCE_DIR}/cron-users.txt" 2>/dev/null | grep -vE '^[[:space:]]*#|^=== ' | grep -iE "$RISKY")
if [[ -n "$cron_risky" ]]; then
    add_finding "CRITICAL" "Suspicious cron job" "$cron_risky" "Find out who added it. Copy the script it fetches before you remove it."
fi

save_evidence "systemd-services.txt" "systemctl list-units --type=service --all --no-pager"
save_evidence "systemd-timers.txt" "systemctl list-timers --all --no-pager"
save_evidence "systemd-user-services.txt" "find /etc/systemd /run/systemd /usr/lib/systemd ~/.config/systemd \\( -name '*.service' -o -name '*.timer' \\) -exec ls -la {} +"
recent_services=$(find /etc/systemd/system /usr/lib/systemd/system -name "*.service" -mtime -7 2>/dev/null)
if [[ -n "$recent_services" ]]; then
    save_files "recent-services.txt" "$recent_services"
    add_finding "MEDIUM" "Services changed in the last 7 days" "$(count_lines "$recent_services"), listed in recent-services.txt" "Compare them with your change records and with the package they belong to."
fi

save_evidence "initd-scripts.txt" "ls -la /etc/init.d/"
save_evidence "rc-local.txt" "cat /etc/rc.local"
if [[ -f /etc/rc.local ]] && grep -qvE '^[[:space:]]*(#|$)|exit 0' /etc/rc.local; then
    add_finding "HIGH" "Commands in rc.local" "/etc/rc.local runs commands at start" "Check that each line is yours."
fi

save_evidence "shell-profiles.txt" "cat /etc/profile /etc/bash.bashrc /etc/environment; for h in /home/*/ /root/; do echo \"=== \$h ===\"; cat \"\${h}.bashrc\" \"\${h}.bash_profile\" \"\${h}.profile\" \"\${h}.bash_login\" \"\${h}.zshrc\"; done"
# Debian and Ubuntu ship every account with two harmless eval lines, for lesspipe and dircolors.
profile_risky=$(cat /etc/profile /etc/bash.bashrc /home/*/.bashrc /home/*/.bash_profile /root/.bashrc /root/.bash_profile 2>/dev/null | grep -v '^[[:space:]]*#' | grep -vE 'lesspipe|dircolors' | grep -iE 'curl|wget|(^|[^[:alnum:]])nc |python.*-c|bash.*-i|/dev/tcp|base64.*decode|eval')
if [[ -n "$profile_risky" ]]; then
    add_finding "CRITICAL" "Suspicious line in a shell profile" "$profile_risky" "It runs each time that user signs in. Find the file in shell-profiles.txt and check who changed it."
fi

save_evidence "ssh-authorized-keys.txt" "find / \\( -path /proc -o -path /sys \\) -prune -o \\( -name authorized_keys -o -name authorized_keys2 \\) -exec cat {} +"
log_data "SSH keys that can sign in: $(grep -c 'ssh-' "${EVIDENCE_DIR}/ssh-authorized-keys.txt")"

save_evidence "sshd-config.txt" "cat /etc/ssh/sshd_config"
if grep -qiE '^[[:space:]]*PermitRootLogin[[:space:]]+yes' /etc/ssh/sshd_config 2>/dev/null; then
    add_finding "HIGH" "Root can sign in over SSH" "PermitRootLogin is yes" "Set it to no or to prohibit-password."
fi

save_evidence "ld-preload.txt" "cat /etc/ld.so.preload; echo ---; env | grep LD_PRELOAD"
if [[ -s /etc/ld.so.preload ]]; then
    add_finding "CRITICAL" "A library is loaded into every program" "$(cat /etc/ld.so.preload)" "Rootkits hide this way. The file /etc/ld.so.preload is empty or absent on most machines."
fi

save_evidence "at-jobs.txt" "atq; ls -la /var/spool/at/"

log_pass "Persistence done"
fi

# ---------------------------------------------------------------- 4. malware

if $RUN_MALWARE; then
section "Malware"

for dir in /tmp /var/tmp /dev/shm /usr/lib /opt /var/run; do
    hidden=$(find "$dir" -name '.??*' -type f 2>/dev/null | head -5)
    if [[ -n "$hidden" ]]; then
        save_files "hidden-files${dir//\//-}.txt" "$hidden"
        add_finding "HIGH" "Hidden files in ${dir}" "$hidden" "Find out which program made them."
    fi
done

world_writable=$(find / \( -path /proc -o -path /sys \) -prune -o -type f -perm -0002 -executable -print 2>/dev/null)
if [[ -n "$world_writable" ]]; then
    save_text "world-writable-exec.txt" "$(head -100 <<< "$world_writable")"
    add_finding "MEDIUM" "Programs anyone can change" "$(count_lines "$world_writable"), listed in world-writable-exec.txt" "Correct their permissions."
fi

save_evidence "suid-binaries.txt" "find / \\( -path /proc -o -path /sys \\) -prune -o -type f \\( -perm -4000 -o -perm -2000 \\) -exec ls -la {} +"
unusual_suid=$(find / \( -path /proc -o -path /sys \) -prune -o -type f -perm -4000 -print 2>/dev/null | grep -vE '^/(usr/)?s?bin/|^/usr/lib|^/snap/' | head -20)
if [[ -n "$unusual_suid" ]]; then
    add_finding "HIGH" "SUID programs in unusual places" "$unusual_suid" "They run as their owner, often root. Remove the bit from any you do not need."
fi

WEBSHELL_SIGS='eval\s*\(\s*base64_decode|eval\s*\(\s*\$_|system\s*\(\s*\$_|exec\s*\(\s*\$_|passthru|shell_exec|proc_open|popen\s*\(|assert\s*\(\s*\$_|preg_replace.*\/e|<?php.*\$_GET.*eval|<?php.*\$_POST.*system|c99shell|r57shell|WSO\s|b374k|FilesMan|AnonymousFox'
webshells=$(grep -rlE "$WEBSHELL_SIGS" /var/www /srv/www /var/html /usr/share/nginx /opt/www /home/*/public_html 2>/dev/null | head -100)
if [[ -n "$webshells" ]]; then
    save_files "webshells.txt" "$webshells" 5
    add_finding "CRITICAL" "Possible webshells" "$webshells" "Copy them, take them out of the web folder, then look in the web server log for who called them. Honest PHP code can match too."
else
    log_pass "No webshell pattern in the web folders"
fi

miners=$(ps -eo pid,user,args | grep -iE 'xmrig|minerd|cpuminer|stratum|nicehash|minergate|coinhive|cryptonight' | grep -v grep)
if [[ -n "$miners" ]]; then
    save_text "crypto-miners.txt" "$miners"
    add_finding "CRITICAL" "A crypto miner is running" "$miners" "Save its file, stop it, and find out how it got here."
fi

save_evidence "reverse-shells.txt" "ps auxww | grep -iE 'bash -i|/dev/tcp|nc -e|ncat -e|python.*socket|perl.*socket|ruby.*socket|socat' | grep -v grep"
reverse_shells=$(ps -eo pid,user,args | grep -iE 'bash.*-i.*>.*&|/dev/tcp|(^|[/ ])(nc|ncat|netcat) .*-e' | grep -v grep)
if [[ -n "$reverse_shells" ]]; then
    add_finding "CRITICAL" "A reverse shell may be running" "$reverse_shells" "Note the address it talks to, then isolate the machine."
fi

save_evidence "rootkit-checks.txt" "
echo 'Processes in /proc that ps does not list:'
for pid in /proc/[0-9]*/; do p=\$(basename \"\$pid\"); ps -p \"\$p\" >/dev/null || echo \"\$p\"; done
echo 'Modules in /proc/modules that lsmod does not list:'
diff <(awk '{print \$1}' /proc/modules | sort) <(lsmod | awk 'NR>1{print \$1}' | sort)
echo 'Programs whose file is deleted:'
ls -la /proc/*/exe | grep '(deleted)' | head -20"

save_evidence "recent-system-changes.txt" "find /usr/bin /usr/sbin /bin /sbin /usr/lib -mtime -1 -type f"
recent_bin=$(find /usr/bin /usr/sbin /bin /sbin -mtime -1 -type f 2>/dev/null | wc -l)
if (( recent_bin > 0 )); then
    add_finding "HIGH" "System programs changed in the last day" "${recent_bin}, listed in recent-system-changes.txt" "An update explains it, or an intruder does. Compare with the package check."
fi

if command -v rpm >/dev/null; then
    save_evidence "rpm-verify.txt" "rpm -Va | head -200"
elif command -v dpkg >/dev/null; then
    save_evidence "dpkg-verify.txt" "dpkg --verify | head -200"
fi

log_pass "Malware done"
fi

# ---------------------------------------------------------------- 5. accounts

if $RUN_USERS; then
section "Accounts"

save_evidence "passwd.txt" "cat /etc/passwd"
save_evidence "group.txt" "cat /etc/group"
save_evidence "shadow-perms.txt" "ls -la /etc/shadow /etc/gshadow"

uid0=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)
if (( $(count_lines "$uid0") > 1 )); then
    add_finding "CRITICAL" "More than one root account" "${uid0//$'\n'/, }" "Only root should have the user number 0."
fi

save_evidence "login-shells.txt" "grep -vE '/nologin|/false|/sync|/shutdown|/halt' /etc/passwd"
log_data "Accounts with a shell: $(wc -l < "${EVIDENCE_DIR}/login-shells.txt")"

no_pass=$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null)
if [[ -n "$no_pass" ]]; then
    add_finding "HIGH" "Accounts without a password" "${no_pass//$'\n'/, }" "Set a password or lock the account."
fi

save_evidence "sudoers.txt" "cat /etc/sudoers /etc/sudoers.d/*"
nopasswd=$(grep -v '^[[:space:]]*#' "${EVIDENCE_DIR}/sudoers.txt" | grep NOPASSWD)
if [[ -n "$nopasswd" ]]; then
    add_finding "MEDIUM" "Sudo without a password" "$nopasswd" "Keep only the rules a service really needs."
fi

save_evidence "last-logins.txt" "last -50"
save_evidence "lastb-failed.txt" "lastb -50"
save_evidence "wtmp-logins.txt" "last -f /var/log/wtmp | head -100"
save_evidence "currently-logged.txt" "w; echo ---; who"
failed_logins=$(lastb 2>/dev/null | grep -vcE '^$|^btmp begins')
if (( failed_logins > 50 )); then
    add_finding "HIGH" "Many failed sign-ins" "${failed_logins} in /var/log/btmp" "Look at the addresses in lastb-failed.txt and block the ones that keep trying."
fi

save_evidence "auth-log.txt" "cat ${SIGNIN_LOGS[*]} | grep -E 'sshd|sudo|su:' | tail -500"
ssh_accepted=$(cat "${SIGNIN_LOGS[@]}" 2>/dev/null | grep -c "Accepted")
ssh_failed=$(cat "${SIGNIN_LOGS[@]}" 2>/dev/null | grep -c "Failed")
log_data "SSH sign-ins in the log: ${ssh_accepted} accepted, ${ssh_failed} failed"
save_evidence "recent-users.txt" "cat ${SIGNIN_LOGS[*]} | grep -E 'useradd|adduser|new user' | tail -20"

log_pass "Accounts done"
fi

# ---------------------------------------------------------------- 6. logs

if $RUN_LOGS; then
section "Logs"

for logfile in /var/log/{syslog,messages,auth.log,secure,kern.log,dmesg,cron,maillog} /var/log/httpd/{access,error}_log /var/log/{nginx,apache2}/{access,error}.log; do
    if [[ -f "$logfile" ]]; then
        name=${logfile#/}
        save_evidence "log-${name//\//-}.txt" "tail -2000 $logfile"
    fi
done

save_evidence "log-gaps.txt" "
for lf in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure; do
    [[ -f \$lf ]] || continue
    echo \"=== \$lf ===\"
    echo \"Size: \$(wc -c < \$lf) bytes, \$(wc -l < \$lf) lines\"
    echo \"First: \$(head -1 \$lf)\"
    echo \"Last: \$(tail -1 \$lf)\"
done"

for lf in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure; do
    if [[ -f "$lf" && ! -s "$lf" ]]; then
        add_finding "CRITICAL" "An empty log" "${lf} has nothing in it" "It may have been wiped, or rotated a moment ago. Compare with the copy in your SIEM or backup."
    fi
done

save_evidence "audit-log.txt" "ausearch -m execve -ts today | tail -500 || tail -500 /var/log/audit/audit.log"

bf_count=$(cat "${SIGNIN_LOGS[@]}" 2>/dev/null | grep -cE "Failed password|authentication failure")
if (( bf_count > 100 )); then
    add_finding "HIGH" "Signs of password guessing" "${bf_count} failed sign-ins in the log" "Look for an accepted sign-in from one of those addresses, then block them."
fi

priv_esc=$(cat "${SIGNIN_LOGS[@]}" 2>/dev/null | grep -cE 'sudo.*FAILED|COMMAND.*sudo|su\[.*authentication failure')
if (( priv_esc > 20 )); then
    add_finding "HIGH" "Attempts to become root" "${priv_esc} lines about sudo or su in the log" "See which account they come from."
fi

log_pass "Logs done"
fi

# ---------------------------------------------------------------- 7. what to search for elsewhere

if $RUN_IOC; then
section "Indicators"

PRIVATE='^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|0\.)'
IPV4='[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'

# with the connections saved at the start, which may have closed since
save_evidence "ioc-ips.txt" "{ cat \"\$EVIDENCE_DIR/outbound-connections.txt\"; ss -tn state established | awk 'NR > 1 {print \$4}'; } | grep -oE '$IPV4' | grep -vE '$PRIVATE' | sort -u"
log_data "Outside addresses it was connected to: $(wc -l < "${EVIDENCE_DIR}/ioc-ips.txt")"
save_evidence "ioc-ips-logs.txt" "grep -hoE '$IPV4' /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages | grep -vE '$PRIVATE' | sort | uniq -c | sort -rn | head -50"
save_evidence "ioc-domains.txt" "grep -hoE '[a-zA-Z0-9][-a-zA-Z0-9]*\\.[a-zA-Z]{2,}' /var/log/syslog /var/log/messages | sort -u | head -200"
save_evidence "ioc-urls.txt" "grep -rhoE --exclude-dir=${CASE_NAME} 'https?://[^ \"<>]+' /var/log/syslog /var/log/messages /var/log/auth.log /tmp /var/tmp | sort -u | head -100"
save_evidence "ioc-hashes.txt" "
echo '# System programs changed in 3 days'
find /usr/bin /usr/sbin /bin /sbin -mtime -3 -type f -exec sha256sum {} +
echo '# Programs in /tmp'
find /tmp -type f -executable -exec sha256sum {} +
echo '# Files in /dev/shm'
find /dev/shm -type f -exec sha256sum {} +"
save_evidence "ioc-history.txt" "
for h in /root/.bash_history /home/*/.bash_history /root/.zsh_history /home/*/.zsh_history; do
    [[ -f \$h ]] || continue
    echo \"=== \$h ===\"
    grep -iE 'wget|curl|nc |ncat|python.*http|base64|eval|chmod.*777|/dev/tcp|reverse|shell|passwd|shadow|ssh-keygen|authorized_keys|iptables.*-F|history.*-c' \"\$h\" | tail -30
done"
history_risky=$(cat /root/.bash_history /home/*/.bash_history 2>/dev/null | grep -iE 'wget.*\|.*sh|curl.*\|.*bash|base64.*decode|nc.*-e |/dev/tcp' | head -20)
if [[ -n "$history_risky" ]]; then
    add_finding "HIGH" "Suspicious commands in a shell history" "$history_risky" "See in ioc-history.txt which account typed them."
fi

log_pass "Indicators done"
fi

# ---------------------------------------------------------------- 8. order of events

if $RUN_TIMELINE; then
section "Timeline"

save_evidence "timeline-files.txt" "find / -xdev -type f -mtime -3 ! -path '*/${CASE_NAME}/*' -printf '%T+ %p\\n' | sort -r | head -500"
save_evidence "timeline-auth.txt" "cat ${SIGNIN_LOGS[*]} | grep -E 'Accepted|Failed|session opened|session closed|sudo:' | tail -200"
save_evidence "timeline-packages.txt" "
if [[ -f /var/log/dpkg.log ]]; then grep ' install ' /var/log/dpkg.log | tail -50
elif [[ -f /var/log/yum.log ]]; then tail -50 /var/log/yum.log
elif command -v rpm >/dev/null; then rpm -qa --last | head -50
fi"
save_evidence "timeline-logins.txt" "last -50"

log_pass "Timeline done"
fi

# ---------------------------------------------------------------- report

total=${#F_LEVEL[@]}
noun="findings"; (( total == 1 )) && noun="finding"
score=$((100 - CRITICAL_COUNT * 15 - HIGH_COUNT * 8 - MEDIUM_COUNT * 3))
(( score < 0 )) && score=0

# with sed, because newer versions of Bash read "&" in a replacement as the match itself
esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' <<< "$1"; }

findings_rows() {
    local level word i
    for level in CRITICAL HIGH MEDIUM; do
        word=${level,,}
        for ((i = 0; i < total; i++)); do
            [[ "${F_LEVEL[i]}" == "$level" ]] || continue
            printf '<tr class="%s"><td>%s</td><td><b>%s</b><pre>%s</pre></td><td>%s</td></tr>\n' "$word" "${word^}" "$(esc "${F_TITLE[i]}")" "$(esc "${F_DETAIL[i]}")" "$(esc "${F_FIX[i]}")"
        done
    done
}

evidence_rows() {
    local f
    for f in "$EVIDENCE_DIR"/*; do
        [[ -s "$f" ]] && printf '<tr><td>%s</td><td>%s</td></tr>\n' "$(esc "${f##*/}")" "$(wc -c < "$f")"
    done
}

if ! $NO_REPORT; then
cat > "$REPORT_FILE" << EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(esc "$HOSTNAME"), ShadowPulse report</title>
<style>
:root { --paper: #f8f6fb; --ink: #1d1730; --soft: #585069; --line: #d9d3e3; --violet: #231942; --critical: #a01526; --high: #a34200; --medium: #755700; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 16px/1.55 system-ui, "Segoe UI", Roboto, "Noto Sans", sans-serif; }
header { padding: 28px 0; background: var(--violet); color: #f8f6fb; }
.wrap { width: min(1080px, 100% - 40px); margin: 0 auto; }
h1 { margin: 0; font-size: 32px; line-height: 1.25; overflow-wrap: anywhere; }
header p { margin: 6px 0 0; color: #cfc4e4; }
h2 { margin: 44px 0 12px; font-size: 21px; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 28px; margin: 28px 0 0; }
dt { color: var(--soft); } dd { margin: 0; overflow-wrap: anywhere; }
.sum { margin: 28px 0 0; font-size: 20px; }
.sum b { font-size: 40px; line-height: 1.2; }
.soft { color: var(--soft); }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 14px 24px 14px 0; border-top: 1px solid var(--line); text-align: left; vertical-align: top; }
th { border: 0; padding-block: 0 8px; font-weight: 400; color: var(--soft); }
.found td:first-child { width: 96px; font-weight: 700; } .found td:last-child { width: 34%; }
.found pre { margin: 6px 0 0; color: var(--soft); font: 14px/1.5 ui-monospace, Menlo, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
.critical td:first-child { color: var(--critical); } .high td:first-child { color: var(--high); } .medium td:first-child { color: var(--medium); }
.files td { padding-block: 7px; font-size: 15px; } .files td:last-child { width: 120px; text-align: right; font-variant-numeric: tabular-nums; }
code { padding: 2px 6px; background: #ebe6f3; font: 14px/1.6 ui-monospace, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
footer { margin: 56px 0 40px; color: var(--soft); }
@media (max-width: 720px) { .found tr { display: block; padding: 14px 0; border-top: 1px solid var(--line); } .found th { display: none; } .found td, .found td:first-child, .found td:last-child { display: block; width: auto; padding: 0 0 6px; border: 0; } }
@media print { header { background: none; color: inherit; } header p { color: var(--soft); } tr { break-inside: avoid; } }
</style>
</head>
<body>
<header><div class="wrap"><h1>$(esc "$HOSTNAME")</h1><p>First look after an incident, ${DATE_ISO}</p></div></header>
<main class="wrap">
<p class="sum"><b>${total}</b> ${noun}: ${CRITICAL_COUNT} critical, ${HIGH_COUNT} high, ${MEDIUM_COUNT} medium</p>
<p class="soft">Score ${score} out of 100. It starts at 100 and loses 15 for each critical finding, 8 for a high one and 3 for a medium one.</p>
<dl>
<dt>Kernel</dt><dd>$(esc "$(uname -r)")</dd>
<dt>Collected by</dt><dd>$(esc "$(whoami)")</dd>
<dt>Parts run</dt><dd>${MODULE_COUNT} of 8</dd>
<dt>Case folder</dt><dd>$(esc "$CASE_DIR")</dd>
</dl>
<h2>What was found</h2>
$(if (( total > 0 )); then echo '<table class="found"><tr><th>Level</th><th>Finding</th><th>What to do</th></tr>'; findings_rows; echo '</table>'; else echo '<p>None of the checks found anything. That is not proof that the machine is clean.</p>'; fi)
<h2>Evidence</h2>
<table class="files"><tr><th>File</th><th>Bytes</th></tr>
$(evidence_rows)
</table>
<h2>Check the evidence</h2>
<p>The SHA-256 of each file is in chain-of-custody.sha256. In the case folder run <code>sha256sum -c chain-of-custody.sha256</code>. Keep a copy of that file somewhere else, because whoever can change the evidence can change it too.</p>
<footer>ShadowPulse ${VERSION}, by Ali AlEnezi</footer>
</main>
</body>
</html>
EOF
(cd "$CASE_DIR" && sha256sum report.html >> "$HASHES_FILE")
fi

# ---------------------------------------------------------------- summary

printf '\n%s%s %s on %s%s: %s critical, %s high, %s medium\n' "$BOLD" "$total" "$noun" "$HOSTNAME" "$N" "$CRITICAL_COUNT" "$HIGH_COUNT" "$MEDIUM_COUNT"
printf '  Evidence  %s\n' "$EVIDENCE_DIR"
$NO_REPORT || printf '  Report    %s\n' "$REPORT_FILE"
printf '  Hashes    %s\n' "$HASHES_FILE"
exit 0
