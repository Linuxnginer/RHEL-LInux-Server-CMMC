#!/usr/bin/env bash
# ============================================================
# CMMC LINUX SECURITY AUDIT
# Rocky Linux / RHEL 8.x / 9.x
#
# MODE: READ-ONLY
# Does NOT modify system configuration.
#
# OUTPUT:
#   /root/${HOSTNAME}-security-audit-${DATE}.txt
#
# Example:
#   /root/server01-security-audit-2026-12-02_19-45-22.txt
#
# Exit codes:
#   0 = No FAIL findings
#   1 = FAIL findings detected
#   2 = Script/runtime error
# ============================================================

set -uo pipefail

VERSION="1.0"
DATE="$(date '+%Y-%m-%d_%H-%M-%S')"
HOSTNAME="$(hostname -s 2>/dev/null || hostname)"

# ============================================================
# OUTPUT - TXT ONLY
# ============================================================

REPORT_DIR="/root"
REPORT="$REPORT_DIR/${HOSTNAME}-security-audit-${DATE}.txt"

PASS=0
WARN=0
FAIL=0
INFO=0

touch "$REPORT" 2>/dev/null || {
    echo "ERROR: Cannot create audit report:"
    echo "$REPORT"
    exit 2
}

# ============================================================
# FUNCTIONS
# ============================================================

log_result() {
    local status="$1"
    local control="$2"
    local test="$3"
    local result="$4"

    case "$status" in
        PASS) ((PASS++)) ;;
        WARN) ((WARN++)) ;;
        FAIL) ((FAIL++)) ;;
        INFO) ((INFO++)) ;;
    esac

    printf '[%-4s] %-18s %-42s %s\n' \
        "$status" "$control" "$test" "$result" | tee -a "$REPORT"
}

section() {
    echo "" | tee -a "$REPORT"
    echo "============================================================" | tee -a "$REPORT"
    echo "$1" | tee -a "$REPORT"
    echo "============================================================" | tee -a "$REPORT"
}

get_sshd_value() {
    local key="$1"

    if command -v sshd >/dev/null 2>&1; then
        sshd -T 2>/dev/null |
            awk -v k="$key" '$1 == k {print $2; exit}'
    else
        awk -v k="$key" '
            /^[[:space:]]*#/ {next}
            $1 == k {print $2; exit}
        ' /etc/ssh/sshd_config 2>/dev/null
    fi
}

file_has_setting() {
    local file="$1"
    local setting="$2"

    grep -Eiq "^[[:space:]]*${setting}[[:space:]]+" \
        "$file" 2>/dev/null
}

# ============================================================
# HEADER
# ============================================================

cat > "$REPORT" <<EOF
============================================================
CMMC LINUX SECURITY AUDIT
============================================================
Version:        $VERSION
Hostname:       $HOSTNAME
Date:            $(date)
User:            $(id -un 2>/dev/null)
Kernel:          $(uname -r 2>/dev/null)
Architecture:   $(uname -m 2>/dev/null)
Report:          $REPORT
============================================================
MODE: READ-ONLY
No system configuration was modified.
============================================================
EOF

echo "Starting CMMC Linux security audit..."
echo "Report: $REPORT"

# ============================================================
# OS INFORMATION
# ============================================================

section "1. OPERATING SYSTEM"

if [[ -f /etc/os-release ]]; then

    . /etc/os-release

    log_result INFO "CM.L2-3.4.1" \
        "Operating System" \
        "${PRETTY_NAME:-Unknown}"

    log_result INFO "CM.L2-3.4.1" \
        "OS Version" \
        "${VERSION_ID:-Unknown}"

else

    log_result WARN "CM.L2-3.4.1" \
        "Operating System" \
        "/etc/os-release unavailable"

fi

log_result INFO "CM.L2-3.4.1" \
    "Kernel" \
    "$(uname -r)"

# ============================================================
# ROOT / PRIVILEGED ACCESS
# ============================================================

section "2. PRIVILEGED ACCOUNTS"

ROOT_ACCOUNTS="$(awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null)"

ROOT_COUNT="$(echo "$ROOT_ACCOUNTS" | sed '/^$/d' | wc -l)"

if [[ "$ROOT_COUNT" -eq 1 && "$ROOT_ACCOUNTS" == "root" ]]; then

    log_result PASS "AC.L2-3.1.7" \
        "UID 0 Accounts" \
        "Only root has UID 0"

else

    log_result FAIL "AC.L2-3.1.7" \
        "UID 0 Accounts" \
        "Additional UID 0 accounts: $(echo "$ROOT_ACCOUNTS" | tr '\n' ' ')"

fi

SUDOERS_PERMS="$(stat -c '%a' /etc/sudoers 2>/dev/null || echo UNKNOWN)"

if [[ "$SUDOERS_PERMS" == "440" || "$SUDOERS_PERMS" == "400" ]]; then

    log_result PASS "AC.L2-3.1.5" \
        "/etc/sudoers permissions" \
        "Permissions $SUDOERS_PERMS"

else

    log_result WARN "AC.L2-3.1.5" \
        "/etc/sudoers permissions" \
        "Permissions $SUDOERS_PERMS"

fi

if [[ -d /etc/sudoers.d ]]; then

    BAD_SUDO_FILES="$(
        find /etc/sudoers.d \
            -type f \
            -perm /022 \
            -print 2>/dev/null
    )"

    if [[ -z "$BAD_SUDO_FILES" ]]; then

        log_result PASS "AC.L2-3.1.5" \
            "sudoers.d permissions" \
            "No group/world writable sudoers files"

    else

        log_result FAIL "AC.L2-3.1.5" \
            "sudoers.d permissions" \
            "Writable sudoers files found"

    fi

fi

# ============================================================
# LOCAL USERS
# ============================================================

section "3. LOCAL USER ACCOUNTS"

awk -F: '$3 >= 1000 && $7 !~ /(nologin|false)$/ {print $1}' \
    /etc/passwd 2>/dev/null |
while read -r USER; do

    [[ -z "$USER" ]] && continue

    if passwd -S "$USER" 2>/dev/null |
        grep -qiE ' LK | L '
    then
        STATUS="LOCKED"
    else
        STATUS="ACTIVE"
    fi

    log_result INFO "AC.L2-3.1.1" \
        "Local User" \
        "$USER - $STATUS"

done

# ============================================================
# EMPTY PASSWORDS
# ============================================================

section "4. PASSWORD SECURITY"

EMPTY_PASSWORDS="$(
    awk -F: '($2 == "") {print $1}' \
        /etc/shadow 2>/dev/null
)"

if [[ -z "$EMPTY_PASSWORDS" ]]; then

    log_result PASS "IA.L2-3.5.1" \
        "Empty Passwords" \
        "No local accounts have empty password fields"

else

    log_result FAIL "IA.L2-3.5.1" \
        "Empty Passwords" \
        "Accounts with empty password fields: $(echo "$EMPTY_PASSWORDS" | tr '\n' ' ')"

fi

# ============================================================
# PASSWORD POLICY
# ============================================================

section "5. PASSWORD POLICY"

if [[ -f /etc/login.defs ]]; then

    MIN_DAYS="$(
        awk '$1=="PASS_MIN_DAYS"{print $2}' \
            /etc/login.defs | tail -1
    )"

    MAX_DAYS="$(
        awk '$1=="PASS_MAX_DAYS"{print $2}' \
            /etc/login.defs | tail -1
    )"

    WARN_DAYS="$(
        awk '$1=="PASS_WARN_AGE"{print $2}' \
            /etc/login.defs | tail -1
    )"

    log_result INFO "IA.L2-3.5.1" \
        "Password minimum age" \
        "${MIN_DAYS:-Not configured}"

    log_result INFO "IA.L2-3.5.1" \
        "Password maximum age" \
        "${MAX_DAYS:-Not configured}"

    log_result INFO "IA.L2-3.5.1" \
        "Password warning age" \
        "${WARN_DAYS:-Not configured}"

fi

if [[ -f /etc/security/pwquality.conf ]]; then

    MINLEN="$(
        grep -E '^[[:space:]]*minlen[[:space:]]*=' \
            /etc/security/pwquality.conf |
        tail -1
    )"

    if [[ -n "$MINLEN" ]]; then

        log_result PASS "IA.L2-3.5.1" \
            "Password complexity" \
            "$MINLEN"

    else

        log_result WARN "IA.L2-3.5.1" \
            "Password complexity" \
            "minlen not explicitly configured"

    fi

else

    log_result WARN "IA.L2-3.5.1" \
        "Password complexity" \
        "/etc/security/pwquality.conf not found"

fi

# ============================================================
# ACCOUNT LOCKOUT
# ============================================================

section "6. ACCOUNT LOCKOUT"

LOCKOUT_FOUND=""

for FILE in \
    /etc/security/faillock.conf \
    /etc/pam.d/system-auth \
    /etc/pam.d/password-auth
do

    if [[ -f "$FILE" ]] &&
       grep -Eiq \
       'pam_faillock|deny[[:space:]]*=|unlock_time[[:space:]]*=' \
       "$FILE"
    then
        LOCKOUT_FOUND="yes"
    fi

done

if [[ "$LOCKOUT_FOUND" == "yes" ]]; then

    log_result PASS "AC.L2-3.1.8" \
        "Account lockout" \
        "faillock configuration detected"

else

    log_result WARN "AC.L2-3.1.8" \
        "Account lockout" \
        "faillock configuration not detected"

fi

# ============================================================
# SELINUX
# ============================================================

section "7. SELINUX"

if command -v getenforce >/dev/null 2>&1; then

    SELINUX="$(getenforce 2>/dev/null)"

    case "$SELINUX" in

        Enforcing)

            log_result PASS "SC.L2-3.13.1" \
                "SELinux" \
                "Enforcing"

            ;;

        Permissive)

            log_result WARN "SC.L2-3.13.1" \
                "SELinux" \
                "Permissive"

            ;;

        Disabled)

            log_result FAIL "SC.L2-3.13.1" \
                "SELinux" \
                "Disabled"

            ;;

        *)

            log_result WARN "SC.L2-3.13.1" \
                "SELinux" \
                "Status: $SELINUX"

            ;;

    esac

else

    log_result WARN "SC.L2-3.13.1" \
        "SELinux" \
        "getenforce command unavailable"

fi

# ============================================================
# FIREWALL
# ============================================================

section "8. FIREWALL"

if command -v firewall-cmd >/dev/null 2>&1; then

    FIREWALL_STATE="$(firewall-cmd --state 2>/dev/null)"

    if [[ "$FIREWALL_STATE" == "running" ]]; then

        log_result PASS "SC.L2-3.13.1" \
            "firewalld" \
            "Active"

        ZONES="$(
            firewall-cmd --get-active-zones 2>/dev/null |
            tr '\n' '; '
        )"

        log_result INFO "SC.L2-3.13.1" \
            "Active firewall zones" \
            "$ZONES"

    else

        log_result FAIL "SC.L2-3.13.1" \
            "firewalld" \
            "Not running"

    fi

elif command -v nft >/dev/null 2>&1; then

    RULE_COUNT="$(
        nft list ruleset 2>/dev/null |
        grep -c 'chain' || true
    )"

    if [[ "$RULE_COUNT" -gt 0 ]]; then

        log_result PASS "SC.L2-3.13.1" \
            "nftables" \
            "Ruleset detected"

    else

        log_result WARN "SC.L2-3.13.1" \
            "nftables" \
            "No rules detected"

    fi

else

    log_result FAIL "SC.L2-3.13.1" \
        "Host firewall" \
        "No active firewall framework detected"

fi

# ============================================================
# SSH
# ============================================================

section "9. SSH HARDENING"

if command -v sshd >/dev/null 2>&1 ||
   [[ -f /etc/ssh/sshd_config ]]
then

    ROOT_LOGIN="$(get_sshd_value permitrootlogin)"
    PASSWORD_AUTH="$(get_sshd_value passwordauthentication)"
    EMPTY_PASSWORD="$(get_sshd_value permitemptypasswords)"
    X11_FORWARDING="$(get_sshd_value x11forwarding)"
    MAX_AUTH="$(get_sshd_value maxauthtries)"
    PROTOCOL="$(get_sshd_value protocol)"

    if [[ "$ROOT_LOGIN" == "no" ]]; then

        log_result PASS "AC.L2-3.1.5" \
            "SSH root login" \
            "PermitRootLogin no"

    else

        log_result FAIL "AC.L2-3.1.5" \
            "SSH root login" \
            "PermitRootLogin=${ROOT_LOGIN:-unknown}"

    fi

    if [[ "$PASSWORD_AUTH" == "no" ]]; then

        log_result PASS "IA.L2-3.5.1" \
            "SSH password authentication" \
            "Disabled"

    else

        log_result WARN "IA.L2-3.5.1" \
            "SSH password authentication" \
            "Enabled"

    fi

    if [[ "$EMPTY_PASSWORD" != "yes" ]]; then

        log_result PASS "IA.L2-3.5.1" \
            "SSH empty passwords" \
            "Disabled"

    else

        log_result FAIL "IA.L2-3.5.1" \
            "SSH empty passwords" \
            "Enabled"

    fi

    if [[ "$MAX_AUTH" =~ ^[0-9]+$ ]] &&
       [[ "$MAX_AUTH" -le 6 ]]
    then

        log_result PASS "AC.L2-3.1.8" \
            "SSH authentication attempts" \
            "MaxAuthTries=$MAX_AUTH"

    else

        log_result WARN "AC.L2-3.1.8" \
            "SSH authentication attempts" \
            "MaxAuthTries=${MAX_AUTH:-unknown}"

    fi

    log_result INFO "AC.L2-3.1.12" \
        "SSH X11 forwarding" \
        "${X11_FORWARDING:-unknown}"

else

    log_result INFO "AC.L2-3.1.12" \
        "SSH" \
        "OpenSSH server not installed"

fi

# ============================================================
# SSH CONFIG PERMISSIONS
# ============================================================

if [[ -f /etc/ssh/sshd_config ]]; then

    SSH_PERMS="$(
        stat -c '%a' /etc/ssh/sshd_config 2>/dev/null ||
        echo UNKNOWN
    )"

    if [[ "$SSH_PERMS" == "600" ||
          "$SSH_PERMS" == "644" ]]
    then

        log_result PASS "CM.L2-3.4.2" \
            "sshd_config permissions" \
            "$SSH_PERMS"

    else

        log_result WARN "CM.L2-3.4.2" \
            "sshd_config permissions" \
            "$SSH_PERMS"

    fi

fi

# ============================================================
# AUDITD
# ============================================================

section "10. AUDIT LOGGING"

if command -v systemctl >/dev/null 2>&1 &&
   systemctl is-enabled auditd >/dev/null 2>&1
then
    AUDIT_ENABLED="yes"
else
    AUDIT_ENABLED="no"
fi

if systemctl is-active auditd >/dev/null 2>&1; then

    log_result PASS "AU.L2-3.3.1" \
        "auditd service" \
        "Active"

else

    log_result FAIL "AU.L2-3.3.1" \
        "auditd service" \
        "Not active"

fi

if [[ "$AUDIT_ENABLED" == "yes" ]]; then

    log_result PASS "AU.L2-3.3.1" \
        "auditd startup" \
        "Enabled"

else

    log_result WARN "AU.L2-3.3.1" \
        "auditd startup" \
        "Not enabled"

fi

if command -v auditctl >/dev/null 2>&1; then

    RULE_COUNT="$(
        auditctl -l 2>/dev/null |
        grep -v '^No rules' |
        wc -l
    )"

    if [[ "$RULE_COUNT" -gt 0 ]]; then

        log_result PASS "AU.L2-3.3.1" \
            "Audit rules" \
            "$RULE_COUNT rules detected"

    else

        log_result WARN "AU.L2-3.3.1" \
            "Audit rules" \
            "No audit rules detected"

    fi

fi

# ============================================================
# JOURNAL / LOGGING
# ============================================================

section "11. SYSTEM LOGGING"

if systemctl is-active systemd-journald >/dev/null 2>&1; then

    log_result PASS "AU.L2-3.3.1" \
        "systemd-journald" \
        "Active"

else

    log_result WARN "AU.L2-3.3.1" \
        "systemd-journald" \
        "Not active"

fi

if [[ -d /var/log ]]; then

    LOG_COUNT="$(
        find /var/log -type f 2>/dev/null |
        wc -l
    )"

    log_result INFO "AU.L2-3.3.3" \
        "Log files" \
        "$LOG_COUNT files found under /var/log"

fi

# ============================================================
# TIME SYNCHRONIZATION
# ============================================================

section "12. TIME SYNCHRONIZATION"

if command -v timedatectl >/dev/null 2>&1; then

    SYNC="$(
        timedatectl show \
            -p NTPSynchronized \
            --value 2>/dev/null
    )"

    if [[ "$SYNC" == "yes" ]]; then

        log_result PASS "AU.L2-3.3.1" \
            "Time synchronization" \
            "NTP synchronized"

    else

        log_result WARN "AU.L2-3.3.1" \
            "Time synchronization" \
            "Not synchronized"

    fi

fi

if systemctl is-active chronyd >/dev/null 2>&1; then

    log_result PASS "AU.L2-3.3.1" \
        "chronyd" \
        "Active"

elif systemctl is-active systemd-timesyncd >/dev/null 2>&1; then

    log_result PASS "AU.L2-3.3.1" \
        "systemd-timesyncd" \
        "Active"

else

    log_result WARN "AU.L2-3.3.1" \
        "Time service" \
        "No active time synchronization service detected"

fi

# ============================================================
# FIPS
# ============================================================

section "13. FIPS / CRYPTOGRAPHY"

FIPS_STATUS="unknown"

if [[ -f /proc/sys/crypto/fips_enabled ]]; then
    FIPS_STATUS="$(
        cat /proc/sys/crypto/fips_enabled 2>/dev/null
    )"
fi

if [[ "$FIPS_STATUS" == "1" ]]; then

    log_result PASS "SC.L2-3.13.8" \
        "FIPS mode" \
        "Enabled"

elif [[ "$FIPS_STATUS" == "0" ]]; then

    log_result WARN "SC.L2-3.13.8" \
        "FIPS mode" \
        "Disabled"

else

    log_result WARN "SC.L2-3.13.8" \
        "FIPS mode" \
        "Unable to determine"

fi

# ============================================================
# OPEN PORTS
# ============================================================

section "14. NETWORK SERVICES"

if command -v ss >/dev/null 2>&1; then

    LISTENING="$(ss -lntup 2>/dev/null)"

    echo "$LISTENING" >> "$REPORT"

    PORT_COUNT="$(
        echo "$LISTENING" |
        grep -c 'LISTEN' || true
    )"

    log_result INFO "SC.L2-3.13.1" \
        "Listening TCP services" \
        "$PORT_COUNT detected"

    echo "" >> "$REPORT"
    echo "Listening services:" >> "$REPORT"
    echo "$LISTENING" >> "$REPORT"

fi

# ============================================================
# SUID / SGID
# ============================================================

section "15. SUID / SGID FILES"

SUID_COUNT="$(
    find / \
        -xdev \
        -type f \
        \( -perm -4000 -o -perm -2000 \) \
        -printf '%p\n' \
        2>/dev/null |
    wc -l
)"

log_result INFO "AC.L2-3.1.5" \
    "SUID/SGID binaries" \
    "$SUID_COUNT found"

find / \
    -xdev \
    -type f \
    \( -perm -4000 -o -perm -2000 \) \
    -printf '%p\n' \
    2>/dev/null >> "$REPORT"

# ============================================================
# WORLD WRITABLE FILES
# ============================================================

section "16. WORLD-WRITABLE FILES"

WW_COUNT="$(
    find /etc /usr /var \
        -xdev \
        -type f \
        -perm -0002 \
        -printf '%p\n' \
        2>/dev/null |
    wc -l
)"

if [[ "$WW_COUNT" -eq 0 ]]; then

    log_result PASS "CM.L2-3.4.2" \
        "World-writable system files" \
        "None found"

else

    log_result WARN "CM.L2-3.4.2" \
        "World-writable system files" \
        "$WW_COUNT found"

    find /etc /usr /var \
        -xdev \
        -type f \
        -perm -0002 \
        -printf '%p\n' \
        2>/dev/null >> "$REPORT"

fi

# ============================================================
# CRON / AT
# ============================================================

section "17. SCHEDULED TASKS"

if command -v systemctl >/dev/null 2>&1; then

    if systemctl is-enabled crond >/dev/null 2>&1 ||
       systemctl is-active crond >/dev/null 2>&1
    then

        log_result INFO "AC.L2-3.1.5" \
            "Cron service" \
            "Enabled/active"

    fi

fi

if [[ -f /etc/cron.allow ]]; then

    log_result PASS "AC.L2-3.1.5" \
        "cron.allow" \
        "Present"

elif [[ -f /etc/cron.deny ]]; then

    log_result WARN "AC.L2-3.1.5" \
        "cron access control" \
        "cron.deny present; cron.allow absent"

else

    log_result WARN "AC.L2-3.1.5" \
        "cron access control" \
        "No cron.allow/cron.deny detected"

fi

# ============================================================
# CORE DUMPS
# ============================================================

section "18. CORE DUMPS"

if [[ -f /etc/systemd/coredump.conf ]]; then

    if grep -Eiq \
        '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' \
        /etc/systemd/coredump.conf
    then

        log_result PASS "SC.L2-3.13.8" \
            "Core dump storage" \
            "Disabled"

    else

        log_result INFO "SC.L2-3.13.8" \
            "Core dump storage" \
            "Configuration present"

    fi

else

    log_result INFO "SC.L2-3.13.8" \
        "Core dumps" \
        "Default configuration in use"

fi

# ============================================================
# PACKAGE SECURITY
# ============================================================

section "19. PACKAGE / UPDATE STATUS"

if command -v dnf >/dev/null 2>&1; then

    SECURITY_UPDATES="$(
        dnf updateinfo list security --available \
            2>/dev/null |
        grep -E \
            '^[[:space:]]*(RHSA|RLSA|ELSA)' |
        wc -l
    )"

    if [[ "$SECURITY_UPDATES" -eq 0 ]]; then

        log_result PASS "SI.L2-3.14.1" \
            "Security updates" \
            "No available security advisories detected"

    else

        log_result FAIL "SI.L2-3.14.1" \
            "Security updates" \
            "$SECURITY_UPDATES security advisories available"

    fi

    PACKAGE_COUNT="$(
        rpm -qa 2>/dev/null |
        wc -l
    )"

    log_result INFO "CM.L2-3.4.1" \
        "Installed packages" \
        "$PACKAGE_COUNT"

fi

# ============================================================
# PACKAGE SIGNATURES
# ============================================================

section "20. PACKAGE SIGNATURES"

if command -v rpm >/dev/null 2>&1; then

    BAD_SIG="$(
        rpm -qa 2>/dev/null |
        while read -r PKG; do

            rpm -q \
                --qf '%{SIGPGP:pgpsig}\n' \
                "$PKG" 2>/dev/null |
            grep -qi 'none' &&
                echo "$PKG"

        done |
        head -20
    )"

    if [[ -z "$BAD_SIG" ]]; then

        log_result PASS "SI.L2-3.14.1" \
            "RPM signatures" \
            "No unsigned packages identified in sampled verification"

    else

        log_result WARN "SI.L2-3.14.1" \
            "RPM signatures" \
            "Unsigned packages detected"

        echo "" >> "$REPORT"
        echo "Unsigned package sample:" >> "$REPORT"
        echo "$BAD_SIG" >> "$REPORT"

    fi

fi

# ============================================================
# NETWORK CONFIG
# ============================================================

section "21. NETWORK SECURITY"

if sysctl net.ipv4.ip_forward >/dev/null 2>&1; then

    IP_FORWARD="$(
        sysctl -n net.ipv4.ip_forward 2>/dev/null
    )"

    if [[ "$IP_FORWARD" == "0" ]]; then

        log_result PASS "SC.L2-3.13.1" \
            "IPv4 forwarding" \
            "Disabled"

    else

        log_result WARN "SC.L2-3.13.1" \
            "IPv4 forwarding" \
            "Enabled"

    fi

fi

if sysctl net.ipv4.conf.all.accept_redirects >/dev/null 2>&1; then

    REDIRECTS="$(
        sysctl -n \
            net.ipv4.conf.all.accept_redirects \
            2>/dev/null
    )"

    if [[ "$REDIRECTS" == "0" ]]; then

        log_result PASS "SC.L2-3.13.1" \
            "IPv4 ICMP redirects" \
            "Disabled"

    else

        log_result WARN "SC.L2-3.13.1" \
            "IPv4 ICMP redirects" \
            "Enabled"

    fi

fi

# ============================================================
# IPV6
# ============================================================

section "22. IPV6"

IPV6="$(
    sysctl -n \
        net.ipv6.conf.all.disable_ipv6 \
        2>/dev/null ||
    echo unknown
)"

if [[ "$IPV6" == "1" ]]; then

    log_result INFO "SC.L2-3.13.1" \
        "IPv6" \
        "Disabled"

else

    log_result INFO "SC.L2-3.13.1" \
        "IPv6" \
        "Enabled/not disabled"

fi

# ============================================================
# FILE PERMISSIONS
# ============================================================

section "23. CRITICAL FILE PERMISSIONS"

declare -A CRITICAL_FILES=(
    ["/etc/passwd"]="644"
    ["/etc/group"]="644"
    ["/etc/shadow"]="640"
    ["/etc/gshadow"]="640"
    ["/etc/ssh/sshd_config"]="600"
)

for FILE in "${!CRITICAL_FILES[@]}"; do

    if [[ -f "$FILE" ]]; then

        PERMS="$(
            stat -c '%a' "$FILE" 2>/dev/null
        )"

        EXPECTED="${CRITICAL_FILES[$FILE]}"

        case "$FILE" in

            /etc/passwd|/etc/group)

                if [[ "$PERMS" == "644" ]]; then

                    log_result PASS "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "$PERMS"

                else

                    log_result WARN "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "Expected 644, found $PERMS"

                fi

                ;;

            /etc/shadow|/etc/gshadow)

                if [[ "$PERMS" == "640" ||
                      "$PERMS" == "600" ]]
                then

                    log_result PASS "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "$PERMS"

                else

                    log_result FAIL "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "Permissions $PERMS"

                fi

                ;;

            /etc/ssh/sshd_config)

                if [[ "$PERMS" == "600" ||
                      "$PERMS" == "644" ]]
                then

                    log_result PASS "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "$PERMS"

                else

                    log_result WARN "CM.L2-3.4.2" \
                        "$FILE permissions" \
                        "Permissions $PERMS"

                fi

                ;;

        esac

    fi

done

# ============================================================
# ROOT SSH KEYS
# ============================================================

section "24. ROOT SSH KEYS"

if [[ -f /root/.ssh/authorized_keys ]]; then

    KEY_COUNT="$(
        grep -Ev \
            '^[[:space:]]*(#|$)' \
            /root/.ssh/authorized_keys \
            2>/dev/null |
        wc -l
    )"

    if [[ "$KEY_COUNT" -gt 0 ]]; then

        log_result WARN "AC.L2-3.1.5" \
            "Root authorized SSH keys" \
            "$KEY_COUNT key(s) found"

    else

        log_result PASS "AC.L2-3.1.5" \
            "Root authorized SSH keys" \
            "No active keys"

    fi

else

    log_result PASS "AC.L2-3.1.5" \
        "Root authorized SSH keys" \
        "File not present"

fi

# ============================================================
# LISTENING SERVICES DETAIL
# ============================================================

section "25. LISTENING SERVICES EVIDENCE"

if command -v ss >/dev/null 2>&1; then

    ss -lntup 2>/dev/null |
        tee -a "$REPORT"

fi

# ============================================================
# SECURITY SERVICES
# ============================================================

section "26. SECURITY SOFTWARE / AGENTS"

for SERVICE in \
    auditd \
    firewalld \
    chronyd \
    rsyslog \
    fapolicyd \
    usbguard \
    falcon-sensor \
    crowdstrike \
    osqueryd
do

    if systemctl list-unit-files 2>/dev/null |
       awk '{print $1}' |
       grep -qx "$SERVICE.service"
    then

        STATE="$(
            systemctl is-active "$SERVICE" 2>/dev/null ||
            true
        )"

        ENABLED="$(
            systemctl is-enabled "$SERVICE" 2>/dev/null ||
            true
        )"

        log_result INFO "SI.L2-3.14.2" \
            "$SERVICE" \
            "State=$STATE Enabled=$ENABLED"

    fi

done

# ============================================================
# WORLD WRITABLE DIRECTORIES
# ============================================================

section "27. WORLD-WRITABLE DIRECTORIES"

WW_DIRS="$(
    find /etc /var /usr \
        -xdev \
        -type d \
        -perm -0002 \
        ! -path '/var/tmp/*' \
        ! -path '/var/cache/*' \
        ! -path '/var/lib/*' \
        -printf '%p\n' \
        2>/dev/null
)"

if [[ -z "$WW_DIRS" ]]; then

    log_result PASS "CM.L2-3.4.2" \
        "World-writable directories" \
        "No unexpected directories detected"

else

    log_result WARN "CM.L2-3.4.2" \
        "World-writable directories" \
        "Potentially risky directories detected"

    echo "$WW_DIRS" >> "$REPORT"

fi

# ============================================================
# DISK / MOUNT SECURITY
# ============================================================

section "28. FILESYSTEM MOUNTS"

if command -v findmnt >/dev/null 2>&1; then

    findmnt -rno \
        TARGET,SOURCE,FSTYPE,OPTIONS \
        2>/dev/null |
        tee -a "$REPORT"

    TMP_OPTIONS="$(
        findmnt -no OPTIONS /tmp 2>/dev/null ||
        true
    )"

    if [[ -n "$TMP_OPTIONS" ]]; then

        if echo "$TMP_OPTIONS" | grep -qw noexec; then

            log_result PASS "SC.L2-3.13.1" \
                "/tmp noexec" \
                "Enabled"

        else

            log_result INFO "SC.L2-3.13.1" \
                "/tmp noexec" \
                "Not enabled"

        fi

    fi

fi

# ============================================================
# USB / REMOVABLE MEDIA
# ============================================================

section "29. USB / REMOVABLE MEDIA"

if command -v lsusb >/dev/null 2>&1; then

    USB_COUNT="$(
        lsusb 2>/dev/null |
        wc -l
    )"

    log_result INFO "SC.L2-3.13.1" \
        "USB devices" \
        "$USB_COUNT USB devices detected"

    lsusb 2>/dev/null >> "$REPORT"

else

    log_result INFO "SC.L2-3.13.1" \
        "USB devices" \
        "lsusb unavailable"

fi

if command -v usbguard >/dev/null 2>&1; then

    if systemctl is-active usbguard >/dev/null 2>&1; then

        log_result PASS "SC.L2-3.13.1" \
            "USBGuard" \
            "Active"

    else

        log_result WARN "SC.L2-3.13.1" \
            "USBGuard" \
            "Installed but inactive"

    fi

fi

# ============================================================
# LAST LOGINS
# ============================================================

section "30. LOGIN ACCOUNTABILITY"

if command -v lastlog >/dev/null 2>&1; then

    lastlog 2>/dev/null |
        head -50 >> "$REPORT"

    log_result INFO "AU.L2-3.3.2" \
        "Last login records" \
        "Collected"

fi

if command -v last >/dev/null 2>&1; then

    last -n 20 2>/dev/null >> "$REPORT"

    log_result INFO "AU.L2-3.3.2" \
        "Login history" \
        "Last 20 login records collected"

fi

# ============================================================
# FAILED LOGIN RECORDS
# ============================================================

section "31. FAILED AUTHENTICATION"

if command -v lastb >/dev/null 2>&1; then

    FAILED_COUNT="$(
        lastb 2>/dev/null |
        grep -v '^btmp begins' |
        wc -l
    )"

    log_result INFO "AU.L2-3.3.2" \
        "Failed authentication records" \
        "$FAILED_COUNT records available"

fi

# ============================================================
# SYSTEM SERVICES
# ============================================================

section "32. ENABLED SERVICES"

if command -v systemctl >/dev/null 2>&1; then

    systemctl list-unit-files \
        --type=service \
        --state=enabled \
        2>/dev/null |
        tee -a "$REPORT"

    ENABLED_SERVICES="$(
        systemctl list-unit-files \
            --type=service \
            --state=enabled \
            2>/dev/null |
        grep -c '\.service' ||
        true
    )"

    log_result INFO "CM.L2-3.4.2" \
        "Enabled services" \
        "$ENABLED_SERVICES"

fi

# ============================================================
# AUDIT CONFIGURATION FILES
# ============================================================

section "33. AUDIT CONFIGURATION EVIDENCE"

for FILE in \
    /etc/audit/auditd.conf \
    /etc/audit/rules.d/audit.rules \
    /etc/audit/rules.d/*.rules
do

    if [[ -f "$FILE" ]]; then

        PERMS="$(
            stat -c '%a' "$FILE" 2>/dev/null ||
            echo UNKNOWN
        )"

        log_result INFO "AU.L2-3.3.1" \
            "Audit configuration" \
            "$FILE permissions=$PERMS"

    fi

done

# ============================================================
# SUDO CONFIGURATION EVIDENCE
# ============================================================

section "34. SUDO CONFIGURATION"

if [[ -d /etc/sudoers.d ]]; then

    find /etc/sudoers.d \
        -maxdepth 1 \
        -type f \
        -printf '%p %m\n' \
        2>/dev/null |
        tee -a "$REPORT"

    grep -RhsE \
        '^[[:space:]]*[^#].*(ALL|NOPASSWD)' \
        /etc/sudoers \
        /etc/sudoers.d \
        2>/dev/null |
        tee -a "$REPORT"

fi

# ============================================================
# CRYPTOGRAPHIC CONFIGURATION
# ============================================================

section "35. CRYPTOGRAPHIC CONFIGURATION"

if command -v update-crypto-policies >/dev/null 2>&1; then

    CRYPTO_POLICY="$(
        update-crypto-policies --show 2>/dev/null
    )"

    log_result INFO "SC.L2-3.13.8" \
        "System crypto policy" \
        "$CRYPTO_POLICY"

fi

# ============================================================
# SECURE BOOT
# ============================================================

section "36. SECURE BOOT"

if command -v mokutil >/dev/null 2>&1; then

    SB="$(mokutil --sb-state 2>/dev/null)"

    log_result INFO "SC.L2-3.13.8" \
        "Secure Boot" \
        "$SB"

else

    log_result INFO "SC.L2-3.13.8" \
        "Secure Boot" \
        "mokutil unavailable"

fi

# ============================================================
# HOSTNAME / NETWORK IDENTITY
# ============================================================

section "37. HOST NETWORK IDENTITY"

hostnamectl 2>/dev/null |
    tee -a "$REPORT"

ip addr 2>/dev/null |
    tee -a "$REPORT"

ip route 2>/dev/null |
    tee -a "$REPORT"

# ============================================================
# PACKAGE REPOSITORIES
# ============================================================

section "38. PACKAGE REPOSITORIES"

if command -v dnf >/dev/null 2>&1; then

    dnf repolist 2>/dev/null |
        tee -a "$REPORT"

    REPO_COUNT="$(
        dnf repolist 2>/dev/null |
        grep -E '^[[:space:]]*[a-zA-Z0-9]' |
        grep -vE 'repo id|repolist' |
        wc -l
    )"

    log_result INFO "CM.L2-3.4.1" \
        "Package repositories" \
        "$REPO_COUNT repositories detected"

fi

# ============================================================
# FINAL SUMMARY
# ============================================================

section "AUDIT SUMMARY"

echo "PASS: $PASS" | tee -a "$REPORT"
echo "WARN: $WARN" | tee -a "$REPORT"
echo "FAIL: $FAIL" | tee -a "$REPORT"
echo "INFO: $INFO" | tee -a "$REPORT"

echo "" | tee -a "$REPORT"

if [[ "$FAIL" -eq 0 ]]; then

    echo "OVERALL RESULT: NO CRITICAL FAILURES DETECTED" |
        tee -a "$REPORT"

    OVERALL="PASS"

else

    echo "OVERALL RESULT: SECURITY REVIEW REQUIRED" |
        tee -a "$REPORT"

    OVERALL="FAIL"

fi

echo "" | tee -a "$REPORT"

echo "REPORT:" | tee -a "$REPORT"
echo "  TXT: $REPORT" | tee -a "$REPORT"

echo "" | tee -a "$REPORT"

echo "IMPORTANT:" | tee -a "$REPORT"
echo "This audit evaluates technical configuration indicators." |
    tee -a "$REPORT"

echo "A PASS does not by itself prove CMMC compliance." |
    tee -a "$REPORT"

echo "CMMC assessment also requires organizational, procedural," |
    tee -a "$REPORT"

echo "configuration-management, evidence, and scope validation." |
    tee -a "$REPORT"

echo "" | tee -a "$REPORT"

echo "Audit completed: $(date)" | tee -a "$REPORT"

echo "" | tee -a "$REPORT"

# ============================================================
# EXIT STATUS
# ============================================================

if [[ "$FAIL" -gt 0 ]]; then
    exit 1
else
    exit 0
fi
