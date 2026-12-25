#!/bin/sh
# =============================================================================
# container-escape-audit.sh v1.5 — read-only container escape / privesc audit
# v1.5 additions: section R egress & lateral-movement map — live sockets
#   (ss/netstat or /proc/net/tcp), process tree, service endpoints declared in
#   env/config, NET_PROBE reachability test of those endpoints (data-plane
#   segmentation check) with a Server-header fingerprint, and an
#   OSH_PROBE_TARGETS hook for a driver-injected cross-pod reachability matrix.
#   Also section P: CSR approve/sign + oauthaccesstokens checks (control-plane
#   identity-forging / session-theft paths), mirroring the cluster-side script.
# v1.4 additions: section Q on-disk credential loot (kubeconfig, cloud/docker/ssh/
#   git creds, mounted configmaps — values MASKED, never printed); container-
#   runtime CVE awareness (runc CVE-2019-5736, CVE-2024-21626 "Leaky Vessels");
#   PwnKit (CVE-2021-4034 pkexec); Looney Tunables (CVE-2023-4911 glibc);
#   GameOver(lay) (CVE-2023-2640/32629); ambient/inheritable capability verdicts;
#   co-tenant /proc/*/environ scan; widened Dirty Pipe window (5.16.0-5.16.10);
#   nc-based kubelet/metadata reachability fallback when curl is absent.
# v1.3 additions: /proc/1/root host-filesystem probe (dev:inode comparison vs /,
#   cap-aware severity — from the asfaleia-tech OpenShift pentest guide), and
#   pairing with openshift-cluster-audit.sh (workstation-side companion script).
# v1.2 additions: section P implementing the HackTricks OpenShift privilege-
#   escalation catalog (github.com/HackTricks-wiki/hacktricks-cloud, src/
#   pentesting-cloud/openshift-pentesting/openshift-privilege-escalation/):
#   per-SCC 'use' SSAR checks, run-level SCC-bypass permission combos, missing-
#   service-account dangling-grant scan, Tekton pipeline-SA/annotation checks,
#   token identity decode (oc whoami equivalent), co-tenant pod SCC map.
# v1.1 additions: nosuid-awareness for SUID verdicts, kubelet :10250/:10255 and
#   cloud-metadata network probes, cluster-scope RBAC review, own-pod spec read
#   (SCC annotation/hostPath), kallsyms/dmesg//boot leaks, binfmt_misc, mount
#   propagation flags, world-writable files in the bulk scan, full ns-inode dump.
#
# WHAT IT CHECKS (from inside a running container):
#   capabilities, user-namespace mapping, seccomp/NoNewPrivs/AppArmor/SELinux,
#   kernel vs known LPE-escape CVE windows, rw host mounts & host-root binds,
#   rw /proc/sys & /sys, cgroup release_agent / devices.allow, runtime sockets
#   (docker.sock etc.), devices, host PID/NET namespace sharing, SUID/SGID
#   binaries (GTFOBins-class), file capabilities, gid=0 writable surface
#   (/etc/passwd, shadow, sudoers, ld.so.preload, modprobe, cron, PATH dirs),
#   sudo config, and the Kubernetes service-account token RBAC (read-only).
#
# SAFETY / SCOPE
#   - READ-ONLY: reads /proc /sys /etc, runs find/stat/awk/ls.
#   - One exception: `unshare -Ur true` makes a transient, empty user namespace
#     that is destroyed immediately (no persistent change).
#   - Never prints secret values (tokens, env secret values are redacted).
#   - AUTHORIZED ASSESSMENT ONLY — run only on systems you are allowed to test.
#
# USAGE (inside the target container, as the low-privileged user):
#   sh container-escape-audit.sh > /tmp/esc-report.txt 2>&1
#   grep -E 'CRIT|HIGH' /tmp/esc-report.txt   # hot spots
#
# EXPECTED BASELINE on a well-hardened OpenShift "restricted-v2" pod:
#   CapEff=00000000 CapBnd=00000000, Seccomp:2, uid_map identity (no userns),
#   only tmpfs/secret mounts, ro /proc/sys and /sys, no SUID, SA token present
#   (normal — its RBAC bindings are the thing to check).
#
# Env toggle: AUDIT_FAST=1  -> scan only the root filesystem (-xdev), skip
#                             mounted volumes (much faster on big PVs).
#             NET_PROBE=0   -> skip active network probes (kubelet 10250/10255,
#                             cloud metadata). Default: ON (read-only GETs).
# =============================================================================

PATH="$PATH:/usr/sbin:/sbin"
C=0; H=0; M=0; L=0

hdr()  { printf '\n=== %s ===\n' "$*"; }
say()  { printf '  %s\n' "$*"; }
crit() { printf '[CRIT] %s\n' "$*"; C=$((C+1)); }
high() { printf '[HIGH] %s\n' "$*"; H=$((H+1)); }
med()  { printf '[MED ] %s\n' "$*"; M=$((M+1)); }
low()  { printf '[LOW ] %s\n' "$*"; L=$((L+1)); }
note() { printf '[NOTE] %s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }
isnum() { case "$1" in ''|*[!0-9]*) return 1;; *) return 0;; esac; }

# default_gw: node gateway IP from /proc/net/route (hex, little-endian) — no tools
# beyond awk/cut. Used by the kubelet reachability probes.
default_gw() {
  _g=$(awk '$2=="00000000" && $3!="00000000"{print $3; exit}' /proc/net/route 2>/dev/null)
  [ -n "$_g" ] && [ ${#_g} -eq 8 ] || return 1
  printf '%d.%d.%d.%d' 0x$(printf '%s' "$_g" | cut -c7-8) 0x$(printf '%s' "$_g" | cut -c5-6) \
                       0x$(printf '%s' "$_g" | cut -c3-4) 0x$(printf '%s' "$_g" | cut -c1-2)
}
# tcp_open HOST PORT [timeout] -> 0 if a TCP connection succeeds. Read-only: it
# connects and closes, sending no data. Tries nc (BSD/nmap -z, then busybox via
# timeout), then bash /dev/tcp. A fallback for when curl is not in the image.
tcp_open() {
  _h=$1; _p=$2; _t=${3:-3}
  if have nc; then
    nc -z -w "$_t" "$_h" "$_p" >/dev/null 2>&1 && return 0
    have timeout && timeout "$_t" nc "$_h" "$_p" </dev/null >/dev/null 2>&1 && return 0
  fi
  [ -n "$BASH_VERSION" ] && ( exec 3<>"/dev/tcp/$_h/$_p" ) >/dev/null 2>&1 && return 0
  return 1
}

hex2dec() {
  h=$1; v=0; i=1; n=${#h}
  while [ "$i" -le "$n" ]; do
    c=$(printf '%s' "$h" | cut -c "$i")
    case "$c" in
      [0-9]) d=$c;; [aA]) d=10;; [bB]) d=11;; [cC]) d=12;;
      [dD]) d=13;; [eE]) d=14;; [fF]) d=15;; *) d=0;;
    esac
    v=$(( v * 16 + d )); i=$(( i + 1 ))
  done
  printf '%s' "$v"
}

has_bit() { [ $(( ($1 >> $2) & 1 )) -eq 1 ]; }

# mode helpers (need stat; degrade gracefully)
HAVE_STAT=0
if have stat && stat -c %a / >/dev/null 2>&1; then HAVE_STAT=1; fi
modeo() { stat -c %a "$1" 2>/dev/null; }
gidof() { stat -c %g "$1" 2>/dev/null; }

mount_line() {
  awk -v p="$1" 'BEGIN{b="";l=-1}
    { if ($2==p || substr(p,1,length($2)+1)==$2"/") { if (length($2)>l){l=length($2);b=$0} } }
    END{ print b }' /proc/mounts 2>/dev/null
}
is_ro_mount() {
  mount_line "$1" | awk '($4 ~ /(^|,)ro(,|$)/){found=1} END{exit !found}'
}
mount_opts() { mount_line "$1" | awk '{print $4}'; }
has_nosuid() { mount_opts "$1" | grep -q 'nosuid'; }
# can the CURRENT user (uid=1000770000, gid=0) write it? perm bits + ro mount
can_write() {
  f=$1
  [ -e "$f" ] || return 1
  is_ro_mount "$f" && return 1
  if [ "$HAVE_STAT" -eq 1 ]; then
    p=$(modeo "$f"); [ -n "$p" ] || return 1
    gid=$(gidof "$f")
    gp=$(( (0$p >> 3) & 7 )); op=$(( 0$p & 7 ))
    [ $(( op & 2 )) -eq 2 ] && return 0
    [ "$gid" = "0" ] && [ $(( gp & 2 )) -eq 2 ] && return 0
    return 1
  fi
  [ -w "$f" ]
}

FINDAVAIL=0
if have find; then FINDAVAIL=1; fi
PRUNE='\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /var/run \)'
if [ "$AUDIT_FAST" = "1" ]; then FD="-xdev"; else FD=""; fi

# ---------------------------------------------------------------- A. identity
hdr "A. IDENTITY & ISOLATION BASELINE"
say "date: $(date 2>/dev/null)"
say "id: $(id 2>/dev/null)"
say "hostname: $(cat /etc/hostname 2>/dev/null)"
say "umask: $(umask 2>/dev/null)"
if [ -r /proc/self/status ]; then
  grep -E '^(Uid|Gid|Cap|Seccomp|NoNewPrivs):' /proc/self/status 2>/dev/null | while read -r l; do say "$l"; done
else
  note "/proc/self/status not readable"
fi

# ---------------------------------------------------------------- B. caps
hdr "B. CAPABILITIES (effective set = what matters NOW)"
CAPLIST="0:CHOWN 1:DAC_OVERRIDE 2:DAC_READ_SEARCH 3:FOWNER 4:FSETID 5:KILL 6:SETGID 7:SETUID 8:SETPCAP 9:LINUX_IMMUTABLE 10:NET_BIND_SERVICE 11:NET_BROADCAST 12:NET_ADMIN 13:NET_RAW 14:IPC_LOCK 15:IPC_OWNER 16:SYS_MODULE 17:SYS_RAWIO 18:SYS_CHROOT 19:SYS_PTRACE 20:SYS_PACCT 21:SYS_ADMIN 22:SYS_BOOT 23:SYS_NICE 24:SYS_RESOURCE 25:SYS_TIME 26:SYS_TTY_CONFIG 27:MKNOD 28:LEASE 29:AUDIT_WRITE 30:AUDIT_CONTROL 31:SETFCAP 32:MAC_OVERRIDE 33:MAC_ADMIN 34:SYSLOG 35:WAKE_ALARM 36:BLOCK_SUSPEND 37:AUDIT_READ 38:PERFMON 39:BPF 40:CHECKPOINT_RESTORE"

get_cap() { awk -v f="$1:" '$1==f{print $2}' /proc/self/status 2>/dev/null; }
EFF_HEX=$(get_cap CapEff); PRM_HEX=$(get_cap CapPrm); BND_HEX=$(get_cap CapBnd)
EFF=$(hex2dec "${EFF_HEX:-0}"); PRM=$(hex2dec "${PRM_HEX:-0}"); BND=$(hex2dec "${BND_HEX:-0}")

decode() {
  v=$1; out=""
  for pair in $CAPLIST; do
    n=${pair%%:*}; nm=${pair#*:}
    has_bit "$v" "$n" && out="$out $nm"
  done
  [ -z "$out" ] && out=" (none)"
  printf '%s' "$out"
}
say "CapEff: 0x${EFF_HEX:-0} ->$(decode "$EFF")"
say "CapPrm: 0x${PRM_HEX:-0} ->$(decode "$PRM")"
say "CapBnd: 0x${BND_HEX:-0} ->$(decode "$BND")"

if has_bit "$EFF" 21; then crit "CAP_SYS_ADMIN effective: mount/cgroup/ns control -> direct escape primitives (CVE-2022-0492 release_agent, host mounts)"; fi
if has_bit "$EFF" 1;  then crit "CAP_DAC_OVERRIDE effective: you can edit ANY file in container (/etc/passwd, sudoers) -> root"; fi
if has_bit "$EFF" 2;  then crit "CAP_DAC_READ_SEARCH effective: Shocker-style open_by_handle_at -> read HOST filesystem"; fi
if has_bit "$EFF" 7;  then crit "CAP_SETUID effective: setuid(0) directly (setpriv --reuid 0) -> container root"; fi
if has_bit "$EFF" 6;  then high "CAP_SETGID effective: become any group (incl. shadow/video)"; fi
if has_bit "$EFF" 16; then crit "CAP_SYS_MODULE effective: load kernel modules -> full host kernel access"; fi
if has_bit "$EFF" 17; then crit "CAP_SYS_RAWIO effective: raw disk/memory i/o (/dev/mem, /dev/sdX)"; fi
if has_bit "$EFF" 12; then high "CAP_NET_ADMIN effective: exploit primitives (CVE-2021-22555 class); worse if userns available"; fi
if has_bit "$EFF" 13; then med  "CAP_NET_RAW effective: sniffing/spoofing on pod network"; fi
if has_bit "$EFF" 19; then high "CAP_SYS_PTRACE effective: inject into same-uid processes; escalates if PID ns is shared with host"; fi
if has_bit "$EFF" 27; then med  "CAP_MKNOD effective: create device nodes (device cgroup may still block access)"; fi
if has_bit "$EFF" 34; then med  "CAP_SYSLOG effective: read kernel logs (kptr leak assists exploits)"; fi
if has_bit "$EFF" 38 || has_bit "$EFF" 39; then high "CAP_PERFMON/BPF effective: modern kernel attack surface"; fi
if has_bit "$EFF" 18; then low  "CAP_SYS_CHROOT effective: chroot-escape trick only (container is not chroot)"; fi
if has_bit "$EFF" 24; then low  "CAP_SYS_RESOURCE effective: bypass rlimits (exploit assist)"; fi
if has_bit "$EFF" 3 || has_bit "$EFF" 4; then med "CAP_FOWNER/FSETID effective: edit files you do not own (/etc hooks)"; fi
# bounding-set residue: granted on suid-root exec even if not effective now
for b in 21 16 17 2 1; do
  if has_bit "$BND" "$b" && ! has_bit "$EFF" "$b"; then
    med "cap#$b present in bounding set but not effective: a SUID-root exec (if any survive NoNewPrivs) would grant it"
  fi
done
# ambient (CapAmb) and inheritable (CapInh) sets: ambient caps are the subtle one
# because they survive execve into ANY binary WITHOUT needing SUID or file-caps —
# a plain shell keeps them. section A printed the raw lines; decode + judge here.
AMB_HEX=$(get_cap CapAmb); INH_HEX=$(get_cap CapInh)
AMB=$(hex2dec "${AMB_HEX:-0}"); INH=$(hex2dec "${INH_HEX:-0}")
say "CapInh: 0x${INH_HEX:-0} ->$(decode "$INH")"
say "CapAmb: 0x${AMB_HEX:-0} ->$(decode "$AMB")"
if [ "$AMB" != "0" ]; then
  for b in 21 7 6 1 2 16 17 19; do
    has_bit "$AMB" "$b" && high "ambient capability cap#$b set: survives execve into any binary (no SUID/file-cap needed) — every process you spawn keeps it"
  done
  med "non-empty ambient capability set (CapAmb=0x$AMB_HEX): unusual for a hardened pod; treat these as always-on caps"
fi
[ "$EFF" = "0" ] && say "no effective capabilities — matches a restricted/hardened runtime profile"

# ---------------------------------------------------------------- C. userns
hdr "C. USER NAMESPACE"
for f in /proc/self/uid_map /proc/self/gid_map; do
  [ -r "$f" ] && say "$(basename "$f"): $(tr '\t' ' ' < "$f" 2>/dev/null)"
done
um1=$(awk 'NR==1{print $1, $2}' /proc/self/uid_map 2>/dev/null)
case "$um1" in
  "0 0") say "no user namespace (identity map): in-container uid == host uid; capabilities here are REAL host-namespace caps" ;;
  0\ [1-9]*) say "user namespace: container-root maps to a host uid — different exploit calculus" ;;
  *) say "uid_map unusual: $(echo "$um1" | tr '\t' ' ')" ;;
esac
if have unshare; then
  if unshare -Ur true 2>/dev/null; then
    med "unprivileged user namespaces WORK (unshare -Ur ok): unlocks userns-based exploit class (CVE-2022-0185, CVE-2024-1086, CVE-2023-0386)"
  else
    say "unprivileged userns: blocked (unshare -Ur failed)"
  fi
else
  note "unshare not installed — userns availability unknown"
fi
[ -r /proc/sys/user/max_user_namespaces ] && say "max_user_namespaces: $(cat /proc/sys/user/max_user_namespaces 2>/dev/null)"
[ -r /proc/sys/kernel/unprivileged_userns_clone ] && say "unprivileged_userns_clone: $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null)"

# ---------------------------------------------------------------- D. lsm/seccomp
hdr "D. SECCOMP / LSM / HARDENING SYSCTLS"
NNP=$(awk '$1=="NoNewPrivs:"{print $2}' /proc/self/status 2>/dev/null)
SEC=$(awk '$1=="Seccomp:"{print $2}' /proc/self/status 2>/dev/null)
[ "$NNP" = "1" ] && say "NoNewPrivs=1: SUID/file-cap exec is neutered (good)" || say "NoNewPrivs=$NNP: SUID binaries WILL switch euid on exec"
case "$SEC" in
  0) high "seccomp DISABLED: kernel exploit primitives unfiltered" ;;
  2) say "seccomp filter active (runtime default profile)" ;;
  1) say "seccomp strict mode" ;;
  *) say "seccomp: unknown ($SEC)" ;;
esac
AA=$(cat /proc/self/attr/current 2>/dev/null)
say "LSM context: ${AA:-<none>}"
case "$AA" in
  ""|unconfined*|*unconfined) med "no AppArmor/SELinux confinement (unconfined)" ;;
esac
for s in kernel/yama/ptrace_scope kernel/kptr_restrict kernel/dmesg_restrict kernel/perf_event_paranoid vm/mmap_min_addr; do
  [ -r "/proc/sys/$s" ] && say "$s: $(cat "/proc/sys/$s" 2>/dev/null)"
done
MM=$(cat /proc/sys/vm/mmap_min_addr 2>/dev/null)
[ "$MM" = "0" ] && med "mmap_min_addr=0: null-pointer deref exploits easier"
if [ -r /proc/kallsyms ]; then
  KA=$(head -1 /proc/kallsyms 2>/dev/null | awk '{print $1}')
  case "$KA" in
    ""|0000000000000000) say "/proc/kallsyms readable but addresses zeroed (kptr_restrict effective)" ;;
    *) med "/proc/kallsyms readable with REAL addresses: kernel symbol leak assists exploit development" ;;
  esac
fi
KB=$(ls /boot/vmlinuz* 2>/dev/null | head -1)
if [ -n "$KB" ]; then
  [ -r "$KB" ] && high "kernel image readable from container: $KB (accelerates exploit development)"
  [ -r /boot/System.map ] && med "/boot/System.map readable: full kernel symbol table"
fi
if have dmesg && dmesg 2>/dev/null | head -c 1 >/dev/null; then
  med "dmesg readable: kernel logs may leak addresses/objects (exploit assist)"
fi

# ---------------------------------------------------------------- E. kernel
hdr "E. KERNEL & KERNEL-SPAWNED ROOT HOOKS"
say "uname: $(uname -r 2>/dev/null) $(uname -v 2>/dev/null)"
KV=$(uname -r 2>/dev/null)
set -- $(printf '%s' "$KV" | sed 's/[.+-]/ /g' 2>/dev/null)
if [ $# -ge 3 ] && isnum "$1" && isnum "$2" && isnum "$3"; then
  MAJ=$1; MIN=$2; PAT=$3
  # Dirty COW (CVE-2016-5195) — write to read-only files -> container root
  DC=no
  [ "$MAJ" -lt 4 ] && DC=yes
  if [ "$MAJ" -eq 4 ]; then
    { [ "$MIN" -lt 4 ] || { [ "$MIN" -eq 4 ] && [ "$PAT" -lt 27 ]; } \
      || [ "$MIN" -eq 5 ] || [ "$MIN" -eq 6 ] \
      || { [ "$MIN" -eq 7 ] && [ "$PAT" -lt 10 ]; } \
      || { [ "$MIN" -eq 8 ] && [ "$PAT" -lt 3 ]; }; } && DC=yes
  fi
  [ "$DC" = "yes" ] && med "kernel in Dirty COW window (CVE-2016-5195): write read-only files as unpriv user -> container root (verify distro backport)"
  # Dirty Pipe (CVE-2022-0847) — overwrite ANY readable file, even ro /etc/passwd
  DP=no
  if [ "$MAJ" -eq 5 ] && [ "$MIN" -ge 8 ] && [ "$MIN" -le 16 ]; then
    DP=yes
    { [ "$MIN" -eq 10 ] && [ "$PAT" -ge 102 ]; } && DP=no
    { [ "$MIN" -eq 15 ] && [ "$PAT" -ge 25 ]; } && DP=no
    { [ "$MIN" -eq 16 ] && [ "$PAT" -ge 11 ]; } && DP=no
  fi
  [ "$DP" = "yes" ] && high "kernel in Dirty Pipe window (CVE-2022-0847): overwrite any readable file (ro /etc/passwd included) -> root (verify distro backport)"
  # version-window CVEs, cross-referenced with prerequisites
  [ "$MAJ" -eq 5 ] && { [ "$MIN" -lt 16 ] || { [ "$MIN" -eq 16 ] && [ "$PAT" -lt 3 ]; }; } \
    && med "kernel window for CVE-2022-0185 (fs context UAF) — needs userns + CAP_SYS_ADMIN in it (see section C/B)"
  [ "$MAJ" -eq 5 ] && { [ "$MIN" -lt 16 ] || { [ "$MIN" -eq 16 ] && [ "$PAT" -lt 2 ]; }; } \
    && { has_bit "$EFF" 21 && crit "kernel window for CVE-2022-0492 AND CAP_SYS_ADMIN present: cgroup v1 release_agent escape is live" \
         || low "kernel window for CVE-2022-0492 — needs CAP_SYS_ADMIN (you have none)"; }
  [ "$MAJ" -eq 5 ] && { [ "$MIN" -lt 12 ] || { [ "$MIN" -eq 12 ] && [ "$PAT" -lt 4 ]; }; } \
    && med "kernel window for CVE-2021-22555 (netfilter) — needs CAP_NET_ADMIN or userns"
  [ "$MAJ" -lt 6 ] && med "kernel window for CVE-2023-0386 (overlayfs copy_up) — needs userns + /dev/fuse"
  [ "$MAJ" -lt 6 ] && med "kernel window for CVE-2024-1086 (nf_tables UAF) — needs userns (+NET_ADMIN inside it)"
  # GameOver(lay): Ubuntu-kernel overlayfs unprivileged local root
  case "$(uname -v 2>/dev/null)" in
    *Ubuntu*) med "Ubuntu kernel detected: check GameOver(lay) CVE-2023-2640 / CVE-2023-32629 (overlayfs) — unprivileged local root on unpatched Ubuntu kernels" ;;
  esac
  note "version matching is best-effort: vendor backports (RHEL/Ubuntu) patch without version bumps — check the package changelog; 0-days are never covered by any table"
  note "container-runtime escape CVEs are NOT kernel-version gated — verify runc/crun version on the NODE: CVE-2019-5736 (runc <=1.0-rc6, /proc/self/exe overwrite -> host runc replaced) and CVE-2024-21626 ('Leaky Vessels', runc <=1.1.11, fd/cwd leak -> host filesystem). A detectable signal for the latter is checked in section F."
else
  note "could not parse kernel version; skip CVE window check"
fi
CP=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
say "core_pattern: ${CP:-<unreadable>}"
if is_ro_mount /proc/sys; then low "/proc/sys is read-only: core_pattern/modprobe sysctl escape hooks unusable even after container root"; else high "/proc/sys is WRITABLE: after container root -> host escape via core_pattern pipe"; fi
MP=$(cat /proc/sys/kernel/modprobe 2>/dev/null); say "kernel modprobe path: ${MP:-/sbin/modprobe}"
for f in "${MP:-/sbin/modprobe}" /sbin/request-key /usr/sbin/request-key /sbin/modprobe; do
  if [ -e "$f" ]; then
    say "$f mode $(modeo "$f" 2>/dev/null) gid $(gidof "$f" 2>/dev/null)"
    if can_write "$f"; then crit "$f is WRITABLE by you (gid 0): kernel executes it as HOST root in init namespaces on request_module -> full escape"; fi
  fi
done
if [ -e /sys/kernel/uevent_helper ]; then
  say "uevent_helper mode $(modeo /sys/kernel/uevent_helper 2>/dev/null) gid $(gidof /sys/kernel/uevent_helper 2>/dev/null)"
  if can_write /sys/kernel/uevent_helper; then crit "/sys/kernel/uevent_helper writable: uevents spawn it as HOST root -> escape"; else high "uevent_helper exists on rw-accessible sysfs: becomes a host-root escape hook the moment you get container root"; fi
fi
if [ -e /proc/sys/fs/binfmt_misc/register ]; then
  can_write /proc/sys/fs/binfmt_misc/register && crit "binfmt_misc register WRITABLE: register an interpreter format -> kernel/host-executed escape hook (needs root/caps to exploit)"
fi
PROP=$(awk '$5=="/" { for (i=1;i<=NF;i++) if ($i ~ /^shared:/) {print $i; break} }' /proc/self/mountinfo 2>/dev/null)
if [ -n "$PROP" ]; then
  say "root mount propagation: $PROP"
  has_bit "$EFF" 21 && high "root mount is SHARED propagation AND you hold CAP_SYS_ADMIN: mount-duplication escape tricks apply"
fi

# ---------------------------------------------------------------- F. mounts
hdr "F. MOUNTS / FILESYSTEM BOUNDARY"
say "root fs: $(awk '$2=="/"{print $3" ("$4")"}' /proc/mounts 2>/dev/null | head -1)"
say "/proc mount opts: $(mount_opts /proc 2>/dev/null)"
case "$(mount_opts /tmp 2>/dev/null)" in
  *noexec*) say "/tmp mounted noexec: payload placement limited" ;;
  "") ;;
  *) [ -d /tmp ] && say "/tmp is executable: payload placement possible" ;;
esac
# host filesystem bind mounts (mountinfo: fstype is the field AFTER the "-" separator)
HRB=$(awk '{
  fs=""
  for (i=1;i<=NF;i++) if ($i=="-") { fs=$(i+1); break }
  if ($4=="/" && fs !~ /^(overlay|tmpfs|proc|sysfs|cgroup|cgroup2|devtmpfs|devpts|mqueue|nsfs|tracefs|debugfs|bpf|securityfs|pstore|configfs|fusectl|hugetlbfs|ramfs|autofs|binfmt_misc|squashfs)/)
    print "  "$5" (fstype "fs") — HOST ROOT FILESYSTEM BOUND IN"
}' /proc/self/mountinfo 2>/dev/null)
if [ -n "$HRB" ]; then
  printf '%s\n' "$HRB" | sed 's/^/[CRIT] mount/'
  HCNT=$(printf '%s\n' "$HRB" | grep -c .)
  C=$((C+HCNT))
fi
# non-standard mounts (real hostPaths show up here)
say "non-standard mounts (hostPath candidates):"
if have awk; then
  awk '$3 !~ /^(overlay|tmpfs|proc|sysfs|cgroup|cgroup2|devtmpfs|devpts|mqueue|nsfs|tracefs|debugfs|bpf|securityfs|pstore|configfs|fusectl|hugetlbfs|ramfs|autofs|binfmt_misc|squashfs|iso9660)/ && $2 !~ /^\/(proc|sys|dev)($|\/)/ {print "  "$1" -> "$2" ("$3", "$4")"}' /proc/mounts 2>/dev/null | head -20
fi
if is_ro_mount /proc/sys; then say "/proc/sys: read-only mount"; else high "/proc/sys: NOT read-only"; fi
if is_ro_mount /sys; then say "/sys: read-only mount"; else med "/sys: NOT read-only (sysfs tampering possible with root/caps)"; fi
say "/proc/self/cgroup: $(tr '\n' ' ' < /proc/self/cgroup 2>/dev/null)"
if grep -q '^0::' /proc/self/cgroup 2>/dev/null; then
  say "cgroup v2 in use (release_agent tricks not applicable)"
else
  say "cgroup v1 in use"
  if [ -e /sys/fs/cgroup/release_agent ]; then
    if can_write /sys/fs/cgroup/release_agent && has_bit "$EFF" 21; then crit "cgroup v1 release_agent writable + CAP_SYS_ADMIN: CVE-2022-0492 escape is live"; else high "cgroup v1 release_agent present (writable only with root+caps): escape hook after container root"; fi
  fi
  if [ -e /sys/fs/cgroup/devices/devices.allow ]; then
    can_write /sys/fs/cgroup/devices/devices.allow && crit "devices.allow writable: grant yourself all devices -> host disk access"
  fi
fi
[ -e /dev/fuse ] && med "/dev/fuse present: enables fuse-based exploit chains (CVE-2023-0386 needs userns too)"
[ -e /.dockerenv ] && say "runtime marker: /.dockerenv (docker/containerd)"
[ -e /run/.containerenv ] && say "runtime marker: /run/.containerenv (podman)"
# Leaky Vessels (CVE-2024-21626) detectable signal: runc with the fd/cwd leak
# leaves the process working directory resolving through /proc/<pid>/fd/<n>, which
# can point at the HOST filesystem. A cwd that resolves via /proc fd is the tell.
CWDLINK=$(readlink /proc/self/cwd 2>/dev/null)
case "$CWDLINK" in
  /proc/*/fd/*|*/fd/[0-9]*) high "working directory resolves via /proc fd ($CWDLINK): matches the CVE-2024-21626 'Leaky Vessels' fd-leak pattern -> possible host-filesystem reach; confirm runc <=1.1.11 on the node" ;;
esac

# ---------------------------------------------------------------- G. sockets
hdr "G. RUNTIME / MANAGEMENT SOCKETS"
if [ "$FINDAVAIL" -eq 1 ]; then
  SOCKS=$(eval "find / $FD $PRUNE -prune -o -type s -print 2>/dev/null" | head -40)
  [ -n "$SOCKS" ] && printf '%s\n' "$SOCKS" | sed 's/^/  socket: /'
  printf '%s\n' "$SOCKS" | grep -E 'docker\.sock|containerd\.sock|crio\.sock|cri-dockerd|podman\.sock' >/dev/null 2>&1 && \
    crit "container-runtime socket mounted: mount host / via it (docker -v /:host /var/run/docker.sock API) -> full escape"
  [ -z "$SOCKS" ] && say "no unix sockets found"
fi
DH=$(env 2>/dev/null | grep '^DOCKER_HOST=' | cut -d= -f2-)
if [ -n "$DH" ]; then
  say "DOCKER_HOST=$DH"
  case "$DH" in tcp://*) high "DOCKER_HOST points at a remote docker API reachable from here"; ;; esac
fi

# ---------------------------------------------------------------- H. devices
hdr "H. DEVICES"
ls -l /dev 2>/dev/null | awk 'NR>1{print "  "$0}' | head -40
ls -l /dev 2>/dev/null | awk '$1 ~ /^b/ {print $NF}' | grep -v '^$' >/dev/null 2>&1 && \
  crit "block device(s) in /dev: $(ls -l /dev 2>/dev/null | awk '$1 ~ /^b/ {print $NF}' | tr '\n' ' ') -> raw host disk access (filesystem tampering)"
for d in /dev/mem /dev/kmem /dev/kvm /dev/sda /dev/vda /dev/nvme0 /dev/xvda; do
  [ -e "$d" ] && high "$d exists in container"
done

# ---------------------------------------------------------------- I. namespaces
hdr "I. PID / NET NAMESPACE SHARING"
P1=$(cat /proc/1/comm 2>/dev/null); say "PID1 comm: ${P1:-<unreadable>}"
say "PID1 cmdline: $(tr '\0' ' ' < /proc/1/cmdline 2>/dev/null | cut -c1-120)"
if [ -r /proc/1/ns/pid ] && [ -r /proc/self/ns/pid ]; then
  if [ "$(readlink /proc/1/ns/pid)" = "$(readlink /proc/self/ns/pid)" ]; then
    case "$P1" in systemd|init|*systemd*) crit "PID namespace SHARED with host (PID1=$(cat /proc/1/comm 2>/dev/null)) -> see host processes, /proc/1/environ"; ;; *) med "PID ns shared with whatever booted this container"; ;; esac
  else
    say "own PID namespace (normal)"
  fi
fi
if [ -r /proc/1/environ ]; then
  if [ "$(readlink /proc/1/ns/pid)" = "$(readlink /proc/self/ns/pid)" ] && case "$P1" in systemd|init) true;; *) false;; esac; then
    high "/proc/1/environ READABLE: host init environment (secrets) exposed"
  else
    say "/proc/1/environ readable (PID1 is this container's own init)"
  fi
fi
# co-tenant process environ: when the PID namespace is SHARED, other processes'
# environments (secrets passed as env vars) may be readable. Count readable ones
# other than our own and PID1; a positive count is cross-workload secret exposure.
if [ -r /proc/1/ns/pid ] && [ -r /proc/self/ns/pid ] && \
   [ "$(readlink /proc/1/ns/pid)" = "$(readlink /proc/self/ns/pid)" ]; then
  OE=0
  for pe in /proc/[0-9]*/environ; do
    case "$pe" in /proc/1/environ) continue;; esac
    [ "$pe" = "/proc/$$/environ" ] && continue
    [ -r "$pe" ] || continue
    head -c 1 "$pe" >/dev/null 2>&1 && OE=$((OE+1))
  done
  [ "$OE" -gt 0 ] && high "$OE co-tenant process environ(s) readable (shared PID ns): other workloads' env secrets exposed — grep /proc/*/environ for TOKEN/SECRET/PASSWORD/_KEY"
fi
# /proc/1/root probe: PID1's filesystem root vs ours. Only a finding when they
# DIFFER (own-pidns containers share it trivially). Reads stay DAC-gated unless
# we hold DAC_OVERRIDE/SYS_ADMIN/RAWIO.
if [ "$HAVE_STAT" -eq 1 ]; then
  R1=$(stat -c '%d:%i' /proc/1/root 2>/dev/null)
  RS=$(stat -c '%d:%i' / 2>/dev/null)
  if [ -n "$R1" ] && [ -n "$RS" ] && [ "$R1" != "$RS" ]; then
    if has_bit "$EFF" 21 || has_bit "$EFF" 1 || has_bit "$EFF" 2 || has_bit "$EFF" 17; then
      crit "/proc/1/root is a DIFFERENT filesystem root + you hold DAC/SYS_ADMIN/RAWIO caps: host files readable AND writable through PID1's root -> escape"
    else
      med "/proc/1/root is a different filesystem root (PID1 is not this container): host / structure listable; file reads gated by host DAC — re-test after any cap gain"
    fi
  else
    say "/proc/1/root == / (same filesystem root: PID1 is this container's own init, no host-reach signal)"
  fi
fi
NP=$(ls -d /proc/[0-9]* 2>/dev/null | wc -l)
say "processes visible: $NP"
[ "$NP" -gt 30 ] && med "high process count: possible host PID namespace"
NIC=$(awk 'NR>2' /proc/net/dev 2>/dev/null | wc -l)
say "network interfaces: $NIC"
[ "$NIC" -gt 3 ] && med "many interfaces: possible host/shared network namespace"
for ns in pid user net ipc uts cgroup mnt; do
  [ -r "/proc/self/ns/$ns" ] && say "$ns ns inode: $(readlink "/proc/self/ns/$ns" 2>/dev/null)"
done

# ---------------------------------------------------------------- J. suid/sgid
hdr "J. SUID / SGID BINARIES"
GTFO=" awk bash busybox csh dash fish find gdb gawk less man more mv cp tar zip strace ltrace screen tmux vi vim view ex vimdiff rvim rview nmap emacs xargs env "
if [ "$FINDAVAIL" -eq 1 ]; then
  SUIDS=$(eval "find / $FD $PRUNE -prune -o -type f -perm -4000 -print 2>/dev/null" | head -100)
  if [ -n "$SUIDS" ]; then
    printf '%s\n' "$SUIDS" | sed 's/^/  suid: /'
    if [ "$NNP" = "1" ]; then
      low "SUID binaries exist but NoNewPrivs=1: they will NOT grant euid 0"
    else
      EFFSUID=0
      for b in $SUIDS; do
        bn=$(basename "$b" 2>/dev/null)
        has_nosuid "$(dirname "$b" 2>/dev/null)" && continue
        EFFSUID=$((EFFSUID+1))
        case "$GTFO" in *" $bn "*) crit "suid GTFOBin-class binary: $b (shell/file escape -> euid 0)";; esac
        case "$bn" in python*|perl*|ruby*|php*|lua*|node*) crit "suid interpreter: $b (direct code exec as euid 0)";; esac
        case "$bn" in pkexec) crit "suid pkexec present: PwnKit (CVE-2021-4034) gives local root if polkit is unpatched — independent of the GTFOBins technique";; esac
        case "$bn" in mount|umount|su|chsh|chfn|newgrp|gpasswd|pppd|at|ntfs-3g) high "suid $bn: known privesc/GTFO candidate — check its version against known CVEs";; esac
      done
      if [ "$EFFSUID" -gt 0 ]; then
        high "($EFFSUID) SUID binaries on suid-EFFECTIVE mounts: exec grants euid 0 (= HOST uid 0 here, no userns) — check each against GTFOBins"
      else
        say "SUID binaries exist but all sit on nosuid mounts: dead"
      fi
    fi
  else
    say "no SUID binaries (good — typical for OpenShift images)"
  fi
  SGIDS=$(eval "find / $FD $PRUNE -prune -o -type f -perm -2000 ! -perm -4000 -print 2>/dev/null" | head -20)
  [ -n "$SGIDS" ] && printf '%s\n' "$SGIDS" | sed 's/^/  sgid: /' | sed 's/^/ /'
  [ -z "$SGIDS" ] || low "SGID binaries exist: mostly harmless for gid 0 (you are already group 0)"
  # Looney Tunables (CVE-2023-4911): glibc GLIBC_TUNABLES overflow -> local root.
  # Needs glibc 2.34-2.38 AND a SUID binary to exec, and only bites if SUID elevates.
  if [ "$NNP" != "1" ] && [ -n "$SUIDS" ]; then
    if have ldd; then
      GLV=$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1)
      if [ -n "$GLV" ]; then
        GLMAJ=${GLV%%.*}; GLMIN=${GLV#*.}
        if isnum "$GLMAJ" && isnum "$GLMIN" && [ "$GLMAJ" -eq 2 ] && [ "$GLMIN" -ge 34 ] && [ "$GLMIN" -le 38 ]; then
          high "glibc $GLV in Looney Tunables window (CVE-2023-4911) AND SUID binaries exist: GLIBC_TUNABLES local-root (verify distro backport)"
        else
          say "glibc $GLV (outside the CVE-2023-4911 2.34-2.38 window)"
        fi
      fi
    else
      note "ldd absent (musl/minimal image?): can't check glibc for Looney Tunables (CVE-2023-4911) — verify 2.34-2.38 manually since SUID binaries exist (musl images are not affected)"
    fi
  fi
else
  note "find not available: SUID/SGID scan skipped"
fi

# ---------------------------------------------------------------- K. file caps
hdr "K. FILE CAPABILITIES"
if have getcap; then
  GC=""
  if have timeout; then
    GC=$(eval "timeout 30 getcap -r /usr /bin /sbin /etc /opt /home /root 2>/dev/null" | head -20)
  else
    GC=$(eval "getcap -r /usr /bin /sbin /etc /opt /home /root 2>/dev/null" | head -20)
  fi
  if [ -n "$GC" ]; then
    printf '%s\n' "$GC" | sed 's/^/  cap: /'
    printf '%s\n' "$GC" | grep -Ei 'cap_setuid|cap_sys_admin|cap_dac_override|cap_dac_read_search|cap_sys_ptrace|cap_net_admin|=' >/dev/null 2>&1 && \
      high "file capabilities present above: cap= lines granting root-class powers on exec"
  else
    say "no file capabilities found"
  fi
else
  note "getcap not installed: file-capability scan skipped (run: find / -xdev -type f -exec getcap {} +)"
fi

# ---------------------------------------------------------------- L. gid0-writable surface
hdr "L. GID-0 WRITABLE SURFACE (your main lever: gid=0 makes g+w files YOURS)"
say "as gid 0 you can edit every root-group file with g+w (and anything world-writable) on rw filesystems"
CHECKS="/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/environment /etc/pam.d /etc/init.d /root /root/.bashrc /root/.profile /sbin/modprobe /usr/sbin/modprobe /sbin/request-key /usr/sbin/request-key"
for f in $CHECKS; do
  [ -e "$f" ] || continue
  mp=$(modeo "$f" 2>/dev/null); mg=$(gidof "$f" 2>/dev/null)
  say "$f mode=${mp:-?} gid=${mg:-?} $(is_ro_mount "$f" && echo [ro-mount])"
done
# verdicts on the specific files
can_write /etc/passwd && crit "/etc/passwd WRITABLE by gid 0: append a uid-0 account, then 'su' (su is suid) -> root"
if [ -e /etc/shadow ]; then
  if can_write /etc/shadow; then crit "/etc/shadow WRITABLE by gid 0: replace root hash -> su root"
  elif [ "$(gidof /etc/shadow)" = "0" ] && [ $(( $(modeo /etc/shadow 2>/dev/null || echo 640) >> 3 & 4 )) -eq 4 ]; then high "/etc/shadow group-readable by root group (gid 0): dump hashes offline -> crack -> su root"; fi
fi
can_write /etc/sudoers && crit "/etc/sudoers WRITABLE: add NOPASSWD ALL for your user"
if [ -e /etc/sudoers.d ] && can_write /etc/sudoers.d; then crit "/etc/sudoers.d WRITABLE: drop a NOPASSWD file"; fi
can_write /etc/ld.so.preload && crit "/etc/ld.so.preload WRITABLE: preload a shared object into every root exec"
if can_write /etc/ld.so.conf || can_write /etc/ld.so.conf.d; then high "ld.so.conf/ld.so.conf.d WRITABLE: persistent preload via config (slower than ld.so.preload but works)"; fi
can_write /etc && high "/etc directory WRITABLE by gid 0: can create /etc/ld.so.preload, tamper with any config below"
can_write /etc/cron.d && high "/etc/cron.d WRITABLE: drop a root cron job (fires only if crond runs in this container)"
can_write /etc/pam.d && high "/etc/pam.d WRITABLE: PAM tampering (e.g. permit empty passwords for su)"
can_write /root && high "/root WRITABLE by gid 0: root's startup hooks are yours"
if can_write /sbin/modprobe || can_write /usr/sbin/modprobe; then crit "modprobe binary WRITABLE by gid 0: kernel runs it as HOST root on request_module -> full escape"; fi
if can_write /sbin/request-key || can_write /usr/sbin/request-key; then crit "request-key WRITABLE by gid 0: kernel-spawned as HOST root -> escape"; fi
# PATH + core binary dirs
say "PATH: $PATH"
for d in $(echo "$PATH" | tr ':' '\n' | sort -u); do
  [ -d "$d" ] && can_write "$d" && crit "PATH directory WRITABLE: $d (plant a binary root will execute)"
done
for d in /usr/local/bin /usr/bin /bin /sbin /usr/sbin /usr/local/sbin; do
  case ":$PATH:" in *":$d:"*) continue;; esac
  if [ -d "$d" ] && can_write "$d"; then crit "$d WRITABLE by gid 0: plant/replace system binaries"; fi
done
# global writable-by-you file scan (gid-0 group-writable OR world-writable)
if [ "$FINDAVAIL" -eq 1 ] && [ "$HAVE_STAT" -eq 1 ]; then
  say "scanning whole filesystem for files writable by you (gid-0 g+w or world-writable)..."
  GW=$(eval "find / $FD $PRUNE -prune -o -type f \( -perm -0020 -o -perm -0002 \) -print 2>/dev/null" | head -500)
  GWC=0; SAMPLE=""
  for f in $GW; do
    p=$(modeo "$f" 2>/dev/null); [ -n "$p" ] || continue
    gid=$(gidof "$f" 2>/dev/null)
    gp=$(( (0$p >> 3) & 7 )); op=$(( 0$p & 7 ))
    if [ $(( op & 2 )) -eq 2 ]; then :; elif [ "$gid" = "0" ] && [ $(( gp & 2 )) -eq 2 ]; then :; else continue; fi
    GWC=$((GWC+1))
    [ "$GWC" -le 25 ] && SAMPLE="$SAMPLE
  $f"
  done
  say "writable-by-you files: $GWC (sample below; every one is editable by you)"
  printf '%s' "$SAMPLE"
  [ "$GWC" -gt 0 ] && med "$GWC files writable by you found: anything here that root executes/reads is a root hook (cross-check section M cron + entrypoints)"
  GWD=$(eval "find / $FD $PRUNE -prune -o -type d \( -perm -0020 -o -perm -0002 \) -print 2>/dev/null" | head -200)
  GDW=0; DSAMPLE=""
  for d in $GWD; do
    p=$(modeo "$d" 2>/dev/null); [ -n "$p" ] || continue
    gid=$(gidof "$d" 2>/dev/null)
    gp=$(( (0$p >> 3) & 7 )); op=$(( 0$p & 7 ))
    if [ $(( op & 2 )) -eq 2 ]; then :; elif [ "$gid" = "0" ] && [ $(( gp & 2 )) -eq 2 ]; then :; else continue; fi
    GDW=$((GDW+1))
    [ "$GDW" -le 15 ] && DSAMPLE="$DSAMPLE
  $d/"
  done
  say "writable-by-you directories: $GDW"
  printf '%s' "$DSAMPLE"
  [ "$GDW" -gt 0 ] && med "$GDW directories writable by you: you can create/replace files inside them"
else
  note "global writable-by-you scan skipped (find or stat missing, or AUDIT_FAST=1 hid mounted volumes)"
fi

# ---------------------------------------------------------------- M. sudo & cron
hdr "M. SUDO & CRON"
if have sudo; then
  SOUT=$(sudo -n -l 2>&1 | head -15)
  printf '%s\n' "$SOUT" | sed 's/^/  /'
  printf '%s\n' "$SOUT" | grep -qi NOPASSWD && crit "passwordless sudo available: 'sudo -l' output above shows exactly what you can run as root"
else
  say "sudo not installed"
fi
[ -r /etc/sudoers ] && high "/etc/sudoers is READABLE by you: review directly"
for c in /etc/crontab /etc/cron.d /etc/cron.daily; do
  if [ -r "$c" ]; then
    say "--- $c (readable) ---"
    if [ -d "$c" ]; then ls -l "$c" 2>/dev/null | sed 's/^/  /'; else grep -v '^#' "$c" 2>/dev/null | grep -v '^$' | sed 's/^/  /'; fi
  fi
done
say "note: cross-check every root cron entry above against the section-L writable list — a writable target script = root hook"

# ---------------------------------------------------------------- N. kubernetes
hdr "N. KUBERNETES / OPENSHIFT (SA token = the #1 real-world OpenShift escape vector)"
SA=/var/run/secrets/kubernetes.io/serviceaccount
if [ -r "$SA/token" ]; then
  say "ServiceAccount token: PRESENT (value not printed)"
  NS=$(cat "$SA/namespace" 2>/dev/null)
  say "namespace: $NS"
  say "secrets mounted under /var/run/secrets:"
  ls -R /var/run/secrets 2>/dev/null | head -40 | sed 's/^/  /'
  say "env var NAMES that look like credentials (values redacted):"
  env 2>/dev/null | sed 's/=.*//' | grep -iE 'TOKEN|SECRET|PASS|CRED|API_KEY|PRIVATE|_KEY|CERT' | sed 's/^/  env: /'
  # OpenShift markers
  if printf '%s' "$NS" | grep -q '^openshift-' || ls "$SA" 2>/dev/null | grep -q 'service-ca.crt' || env 2>/dev/null | grep -qi '^OPENSHIFT'; then
    say "OpenShift detected: uid=1000770000 + gid=0 implies a restricted SCC family (likely restricted-v2: all caps dropped)"
  fi
  if have curl && [ -n "$KUBERNETES_SERVICE_HOST" ]; then
    API="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT:-443}"
    TOK=$(cat "$SA/token" 2>/dev/null)
    say "API server reachable check + authz self-review (non-mutating; same as 'kubectl auth can-i --list'):"
    curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/version" 2>/dev/null | head -c 400 | sed 's/^/  /'; printf '\n'
    BODY=$(printf '{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"%s"}}' "$NS")
    SSR=$(curl -sk --max-time 10 -X POST -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "$BODY" "$API/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" 2>/dev/null | head -c 4000)
    if [ -n "$SSR" ]; then
      printf '%s\n' "$SSR" | sed 's/^/  /'
      printf '%s\n' "$SSR" | grep -q '"verbs":\["\*"\]' && crit "SA has wildcard verbs in namespace '$NS' -> create a privileged pod (hostPath /, hostPID, privileged) -> full escape"
      printf '%s\n' "$SSR" | grep -q 'pods/exec' && crit "SA can exec into pods: pivot into any co-tenant workload"
      printf '%s\n' "$SSR" | grep -qE 'pods|deployments|daemonsets' && high "SA can create/manage workloads in '$NS': check whether a privileged pod / hostPath mount is allowed by the SCC"
      printf '%s\n' "$SSR" | grep -qE 'secrets' && high "SA can read secrets in '$NS': dump co-tenant credentials"
      printf '%s\n' "$SSR" | grep -qE '"nodes/proxy"|"name":"nodes"' && crit "SA has node resource rights (nodes/proxy): proxy access to every node's kubelet API"
      SSR2=$(curl -sk --max-time 10 -X POST -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview"}' "$API/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" 2>/dev/null | head -c 2000)
      if printf '%s\n' "$SSR2" | grep -q '"rules"'; then
        say "cluster-scope rules (SelfSubjectRulesReview without namespace):"
        printf '%s\n' "$SSR2" | grep -oE '"(verbs|resources|nonResourceURLs)":\[[^]]*\]' | sed 's/^/  cluster: /'
        printf '%s\n' "$SSR2" | grep -q '\*' && crit "cluster-scope wildcard rights: full cluster takeover path"
      fi
    else
      note "empty SSR response: API may block this query or the token may be anonymous"
    fi
    PN=${HOSTNAME:-$(hostname 2>/dev/null)}
    if [ -n "$PN" ]; then
      PODJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces/$NS/pods/$PN" 2>/dev/null | head -c 6000)
      if printf '%s' "$PODJ" | grep -q '"kind":"Pod"'; then
        say "own pod spec readable -> SCC annotation: $(printf '%s' "$PODJ" | grep -oE 'openshift.io/scc":"[^"]*"' | head -1)"
        printf '%s' "$PODJ" | grep -oE '"(privileged|hostPID|hostNetwork|hostIPC)":true' | sed 's/^/  own-pod: /'
        printf '%s' "$PODJ" | grep -oE '"path":"[^"]*"' | grep -vE '/(var/run/secrets|etc/hosts|etc/resolv.conf|etc/hostname)' | head -8 | sed 's/^/  own-pod hostPath: /'
      else
        note "own pod spec not readable via API (RBAC-limited SA)"
      fi
    fi
    if [ "${NET_PROBE:-1}" != "0" ]; then
      GWH=$(awk '$2=="00000000" && $3!="00000000"{print $3; exit}' /proc/net/route 2>/dev/null)
      if [ -n "$GWH" ] && [ ${#GWH} -eq 8 ]; then
        GWIP=$(printf '%d.%d.%d.%d' 0x$(printf '%s' "$GWH" | cut -c7-8) 0x$(printf '%s' "$GWH" | cut -c5-6) 0x$(printf '%s' "$GWH" | cut -c3-4) 0x$(printf '%s' "$GWH" | cut -c1-2))
        say "probing node gateway $GWIP kubelet endpoints (read-only GETs; NET_PROBE=0 disables):"
        KBR=$(curl -sk --max-time 4 -H "Authorization: Bearer $TOK" "https://$GWIP:10250/pods" 2>/dev/null | head -c 300)
        case "$KBR" in
          *'"kind":"PodList"'*) crit "kubelet API :10250 accepts OUR SA TOKEN: node-wide pod listing/exec surface exposed" ;;
          *"orbidden"*) say "kubelet :10250 reachable but denies our token (good)" ;;
          "") say "kubelet :10250 not reachable" ;;
          *) med "kubelet :10250 reachable with unexpected response — verify manually (401/403?)" ;;
        esac
        ROP=$(curl -s --max-time 4 "http://$GWIP:10255/pods" 2>/dev/null | head -c 300)
        case "$ROP" in
          *'"kind":"PodList"'*) crit "kubelet READ-ONLY PORT :10255 open: anonymous node-wide pod listing" ;;
          "") ;;
          *) med "kubelet :10255 answered (non-PodList) — verify manually" ;;
        esac
      else
        say "no default gateway found; kubelet probes skipped"
      fi
      if curl -s --max-time 3 -o /dev/null http://169.254.169.254/ 2>/dev/null; then
        med "cloud metadata endpoint 169.254.169.254 reachable from pod: node IAM credential theft vector (IMDSv2/hop-limit mitigates; verify firewall)"
      fi
    fi
  elif have kubectl; then
    say "kubectl available (curl missing):"
    kubectl --token="$(cat "$SA/token" 2>/dev/null)" -n "$NS" auth can-i --list 2>/dev/null | head -30 | sed 's/^/  /'
    kubectl --token="$(cat "$SA/token" 2>/dev/null)" -n "$NS" auth can-i --list 2>/dev/null | grep -q '\*' && crit "kubectl auth can-i shows wildcard permissions: privileged-pod escape likely"
  else
    note "no curl/kubectl in container: run RBAC checks from a box that has kubectl with this token (or check kubelet RBAC bindings from outside)"
  fi
  # nc reachability fallback: without curl we can't speak TLS/bearer, but we can
  # still flag OPEN node/kubelet/metadata TCP ports (a real exposure signal).
  if [ "${NET_PROBE:-1}" != "0" ] && ! have curl; then
    if have nc || [ -n "$BASH_VERSION" ]; then
      GW=$(default_gw)
      if [ -n "$GW" ]; then
        say "nc reachability probe of node gateway $GW (no curl; port-open only — verify manually):"
        tcp_open "$GW" 10250 3 && high "kubelet port :10250 OPEN on node $GW: authenticated kubelet API reachable (needs a token to exploit; curl/kubectl absent here)"
        tcp_open "$GW" 10255 3 && crit "kubelet READ-ONLY port :10255 OPEN on node $GW: likely anonymous node-wide pod listing — confirm: GET http://$GW:10255/pods"
      else
        say "no default gateway found; kubelet reachability probe skipped"
      fi
      tcp_open 169.254.169.254 80 3 && med "cloud metadata 169.254.169.254:80 reachable (nc): node IAM credential-theft vector — verify firewall / IMDSv2 hop-limit"
    else
      note "no curl, nc or bash /dev/tcp: cannot probe node network reachability from here"
    fi
  fi
else
  say "no Kubernetes service-account token mounted (not a k8s pod, or automountServiceAccountToken=false)"
fi

# ---------------------------------------------------------------- P. openshift privesc
# HackTricks OpenShift privilege-escalation catalog, as non-mutating checks:
#   * Use SCC      (openshift-scc.md):      SSAR 'use' on each host-access SCC +
#      'create pods'; admitted-pod SCC read via own-pod annotation (section N).
#   * SCC Bypass   (openshift-scc-bypass.md): privileged namespaces + namespace
#      'openshift.io/run-level' label disable SCC admission -> need (create|patch
#      namespaces) + (create pods).
#   * Missing SA   (openshift-missing-service-account.md): bindings/SCC grants
#      referencing ABSENT service accounts -> create SA (+project) to inherit.
#   * Tekton       (openshift-tekton.md): 'pipeline' SA + pipelines-scc,
#      namespace annotation operator.tekton.dev/scc, TektonConfig maxAllowed.
# All checks are GETs or SelfSubjectAccessReview POSTs (= kubectl auth can-i).
# Exploitation steps (creating SAs/pods/tokens, labelling namespaces) are NOT
# performed by this script — it only verifies the preconditions.
hdr "P. OPENSHIFT PRIVESC MATRIX (HackTricks openshift-privilege-escalation)"
if [ -r "$SA/token" ] && have curl && [ -n "$KUBERNETES_SERVICE_HOST" ] && [ -n "$NS" ]; then
  API="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT:-443}"
  TOK=$(cat "$SA/token" 2>/dev/null)
  # --- identity: oc whoami / oc whoami -z equivalent (token claims, no secret printed)
  TP=$(cut -d. -f2 "$SA/token" 2>/dev/null | tr '_-' '/+')
  case $((${#TP} % 4)) in 2) TP="${TP}==";; 3) TP="${TP}=";; esac
  JP=""; have base64 && JP=$(printf '%s' "$TP" | base64 -d 2>/dev/null)
  if [ -n "$JP" ]; then
    say "token identity (oc whoami -z equivalent): sa=$(printf '%s' "$JP" | grep -o '"serviceaccount":{"name":"[^"]*"' | head -1 | cut -d'"' -f6) ns=$(printf '%s' "$JP" | grep -o '"namespace":"[^"]*"' | head -1 | cut -d'"' -f4)"
  else
    have base64 || note "base64 absent: skipping JWT claim decode (identity still inferred from SSAR / users/~ below)"
  fi
  UJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/apis/user.openshift.io/v1/users/~" 2>/dev/null | head -c 500)
  if printf '%s' "$UJ" | grep -q '"kind":"User"'; then
    say "token is bound to an OpenShift USER '$(printf '%s' "$UJ" | grep -o '"name":"[^"]*"' | head -1 | cut -d'"' -f4)' (not an SA): user-bound privesc paths apply"
  else
    say "token is a ServiceAccount identity (users/~ denied/absent)"
  fi
  # --- SSAR helper (selfsubjectaccessreview = non-mutating can-i)
  ssar() { # verb resource group subresource namespace resourceName
    v=$1; r=$2; g=$3; s=${4:-}; n=${5:-}; rn=${6:-}
    RA="\"verb\":\"$v\",\"resource\":\"$r\",\"group\":\"$g\",\"subresource\":\"$s\""
    [ -n "$rn" ] && RA="\"name\":\"$rn\",$RA"
    [ -n "$n" ] && RA="\"namespace\":\"$n\",$RA"
    SB="{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"spec\":{\"resourceAttributes\":{$RA}}}"
    RR=$(curl -sk --max-time 8 -X POST -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "$SB" "$API/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" 2>/dev/null | head -c 1200)
    printf '%s' "$RR" | grep -q '"allowed":true'
  }
  DCNT=0
  pv() { sev=$1; msg=$2; shift 2; if ssar "$@"; then "$sev" "$msg"; else DCNT=$((DCNT+1)); fi; }
  say "SSAR permission matrix (allowed = HackTricks-documented privesc precondition):"
  # Use SCC: create pods + use on host-access SCCs
  pv crit "create pods in '$NS' (Use SCC: pod under a host-access SCC -> host access)" create pods "" "" "$NS"
  for SC in privileged anyuid hostaccess hostnetwork pipelines-scc; do
    pv crit "SCC 'use' ALLOWED on '$SC' (Use SCC): pods you create may request host namespaces/hostPath under it" use securitycontextconstraints security.openshift.io "" "" "$SC"
  done
  # SCC Bypass: (create|patch namespaces) + create pods -> run-level label
  if ssar create pods "" "" "" "$NS"; then
    if ssar create namespaces "" "" ""; then
      high "SCC Bypass combo: create namespaces + create pods -> label a namespace openshift.io/run-level=0 and SCC admission is skipped (privileged hostNetwork/hostPID/hostPath pod)"
    elif ssar patch namespaces "" "" "" || ssar update namespaces "" "" ""; then
      high "SCC Bypass combo: patch namespaces + create pods -> add run-level label to a namespace you control -> SCC admission skipped"
    fi
  fi
  # Missing Service Account prerequisites + RBAC takeover paths
  pv high "create serviceaccounts in '$NS' (Missing SA: fill a dangling reference to inherit its grant)" create serviceaccounts "" "" "$NS"
  pv high "create projects (Missing SA cluster-scoped refs: create the absent project first)" create projectrequests project.openshift.io "" ""
  pv crit "create serviceaccounts/token in '$NS' (Missing SA/Tekton: mint tokens for any SA whose grant you activated)" create serviceaccounts "" token "$NS"
  pv crit "create rolebindings in '$NS' (bind powerful roles to your own SA)" create rolebindings rbac.authorization.k8s.io "" "$NS"
  pv crit "create clusterrolebindings (bind cluster-admin to yourself = cluster takeover)" create clusterrolebindings rbac.authorization.k8s.io "" ""
  pv crit "escalate on clusterroles (grant any permission cluster-wide)" escalate clusterroles rbac.authorization.k8s.io "" ""
  pv crit "impersonate users (forge arbitrary identities via the API)" impersonate users "" "" ""
  pv high "impersonate groups (act as privileged groups, e.g. system:cluster-admins)" impersonate groups "" "" ""
  pv crit "create pods/exec in '$NS' (pivot into co-tenant workloads)" create pods "" exec "$NS"
  pv high "get secrets in '$NS' (co-tenant credentials incl. SA tokens)" get secrets "" "" "$NS"
  pv crit "create daemonsets (workload on every node; SCC-gated)" create daemonsets apps "" "$NS"
  pv crit "create nodes/proxy (proxy API calls to every node's kubelet)" create nodes "" proxy ""
  pv high "get nodes (node infrastructure enumeration)" get nodes "" "" ""
  pv crit "create machineconfigs (node takeover via Machine Config Operator)" create machineconfigs machineconfiguration.openshift.io "" ""
  pv high "get machineconfigs (read node root configs: keys, hashes, mounts)" get machineconfigs machineconfiguration.openshift.io "" ""
  pv high "create builds in '$NS' (build pods run under permissive build SAs)" create builds build.openshift.io "" "$NS"
  pv crit "approve certificatesigningrequests (approve+sign client certs = forge any identity incl. system:masters)" approve certificatesigningrequests certificates.k8s.io "" ""
  pv crit "sign signers (sign CSRs for a signer = issue trusted client certs)" sign signers certificates.k8s.io "" ""
  pv crit "get oauthaccesstokens (steal other users' live OAuth session tokens)" get oauthaccesstokens oauth.openshift.io "" ""
  say "SSAR matrix: $DCNT of the tested permissions DENIED (each ALLOWED line above is an active path)"
  # --- Missing Service Account: dangling SA references in bindings
  # (binding JSON subjects serialize as {kind,name,namespace} fields, not the
  #  joined system:serviceaccount:ns:name string)
  say "scanning bindings for dangling serviceaccount references (HackTricks Missing SA):"
  RBJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/apis/rbac.authorization.k8s.io/v1/namespaces/$NS/rolebindings" 2>/dev/null | head -c 20000)
  CRBJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" 2>/dev/null | head -c 40000)
  REFS=$(printf '%s\n%s\n' "$RBJ" "$CRBJ" | tr '}' '\n' | grep '"kind":"ServiceAccount"' | sed -n 's/.*"name":"\([^"]*\)","namespace":"\([^"]*\)".*/\2:\1/p' | sort -u | head -10)
  DBL=0
  if [ -n "$REFS" ]; then
    for r in $REFS; do
      rns=${r%%:*}; rsa=${r#*:}
      [ -z "$rns" ] || [ -z "$rsa" ] && continue
      SAST=$(curl -sk --max-time 6 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces/$rns/serviceaccounts/$rsa" 2>/dev/null | head -c 200)
      case "$SAST" in
        *'"code":404'*) high "dangling grant: binding references MISSING SA '$rsa' in project '$rns' — create that SA (and the project, for cluster bindings) to inherit its role/SCC" ;;
        *'"code":403'*|*'"code":401'*) DBL=$((DBL+1)) ;;
      esac
    done
  else
    say "no serviceaccount subject references visible in bindings (or list denied)"
  fi
  [ "$DBL" -gt 0 ] && note "$DBL SA references could not be verified (get denied on their namespaces) — check manually with: oc get sa -A | grep <name>"
  # --- Tekton vector + namespace labels/annotations
  NSJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces/$NS" 2>/dev/null | head -c 8000)
  if printf '%s' "$NSJ" | grep -q '"kind":"Namespace"'; then
    TS=$(printf '%s' "$NSJ" | grep -o 'operator\.tekton\.dev/scc":"[^"]*"' | head -1 | cut -d'"' -f3)
    [ -n "$TS" ] && high "namespace annotation operator.tekton.dev/scc=$TS (HackTricks Tekton): overrides the SCC attached to Tekton workloads in '$NS'"
    RL=$(printf '%s' "$NSJ" | grep -o 'openshift\.io/run-level":"[^"]*"' | head -1 | cut -d'"' -f3)
    [ -n "$RL" ] && crit "OWN namespace label openshift.io/run-level=$RL: SCC admission DISABLED for pods created here (SCC Bypass vector)"
  fi
  SAJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces/$NS/serviceaccounts" 2>/dev/null | head -c 20000)
  if printf '%s' "$SAJ" | grep -q '"name":"pipeline"'; then
    high "Tekton: 'pipeline' SA exists in '$NS' — it carries pipelines-scc (more permissive than restricted-v2); get its token or run workloads under it"
  fi
  TCJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/apis/operator.tekton.dev/v1alpha1/tektonconfigs" 2>/dev/null | head -c 8000)
  TDEF=$(printf '%s' "$TCJ" | grep -o '"default":{"name":"[^"]*"' | head -1 | cut -d'"' -f6)
  TMAX=$(printf '%s' "$TCJ" | grep -o '"maxAllowed":{"name":"[^"]*"' | head -1 | cut -d'"' -f6)
  if [ -n "$TDEF" ] || [ -n "$TMAX" ]; then
    say "TektonConfig SCC: default=${TDEF:-<unset>} maxAllowed=${TMAX:-<UNSET>}"
    case "$TMAX" in
      ""|privileged|anyuid|hostaccess|hostnetwork) high "TektonConfig maxAllowed unset or host-access-class ('$TMAX'): a namespace annotation operator.tekton.dev/scc can lift Tekton workloads to privileged (HackTricks Tekton; set maxAllowed=restricted-v2)" ;;
    esac
  fi
  # --- run-level label across the cluster (SCC bypass staging grounds)
  NSL=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces" 2>/dev/null | head -c 30000)
  NRL=$(printf '%s' "$NSL" | grep -c 'openshift\.io/run-level' 2>/dev/null)
  [ "${NRL:-0}" -gt 0 ] && high "$NRL namespace(s) cluster-wide carry openshift.io/run-level label: SCC admission disabled there (extract names: oc get ns -o yaml | grep run-level)"
  # --- privileged namespaces (SCC admission does not apply inside them)
  say "privileged namespaces where SCC admission does not apply: default kube-system kube-public openshift-node openshift-infra openshift — do NOT run workloads there or grant untrusted users access to them"
  # --- co-tenant pod SCC map
  PJ=$(curl -sk --max-time 8 -H "Authorization: Bearer $TOK" "$API/api/v1/namespaces/$NS/pods?limit=100" 2>/dev/null | head -c 30000)
  if printf '%s' "$PJ" | grep -q '"kind":"PodList"'; then
    NP=$(printf '%s' "$PJ" | grep -o '"uid":"[^"]*"' | wc -l)
    PRIV=$(printf '%s' "$PJ" | grep -o '"privileged":true' | wc -l)
    SCCS=$(printf '%s' "$PJ" | grep -o 'openshift\.io/scc":"[^"]*"' | cut -d'"' -f3 | sort -u | tr '\n' ' ')
    say "co-tenant pods visible: $NP; privileged containers: $PRIV; SCCs in use: ${SCCS:-<none seen>}"
    if [ "$PRIV" -gt 0 ] && ssar create pods "" exec "$NS"; then
      crit "privileged co-tenant pods AND pods/exec allowed: exec into them = immediate host access via their privileged runtime"
    fi
  fi
else
  note "OpenShift privesc matrix skipped (no SA token / curl / API host / namespace)"
fi

# ---------------------------------------------------------------- Q. on-disk creds
# The escape sections above answer "can I break out / become root". This one
# answers "what can I steal to move laterally" — the most common real-world payoff.
# Everything here is read-only and values are MASKED (recognisable, not usable),
# matching the project rule: never print a raw secret value.
hdr "Q. ON-DISK CREDENTIAL LOOT (read-only; values MASKED, never printed)"
HM=${HOME:-/root}
# mask: reveal only enough to recognise a hit (first 3 + last 1 chars + length).
mask() {
  m=$1; n=${#m}
  if [ "$n" -le 6 ]; then printf '******'
  else printf '%s…%s(len %s)' "$(printf '%s' "$m" | cut -c1-3)" "$(printf '%s' "$m" | cut -c"$n")" "$n"
  fi
}
# 1) credential FILES in home dirs and well-known locations (report path, not body)
CREDFILES="$HM/.kube/config /root/.kube/config $HM/.aws/credentials /root/.aws/credentials $HM/.aws/config $HM/.docker/config.json /root/.docker/config.json $HM/.dockercfg $HM/.netrc /root/.netrc $HM/.git-credentials /root/.git-credentials $HM/.config/gcloud/application_default_credentials.json /root/.config/gcloud/application_default_credentials.json $HM/.config/gcloud/credentials.db $HM/.azure/accessTokens.json $HM/.oci/config $HM/.npmrc $HM/.pypirc"
for f in $CREDFILES; do
  [ -f "$f" ] && [ -r "$f" ] && high "credential file readable: $f (mode $(modeo "$f" 2>/dev/null)) — copy-and-pivot material"
done
# SSH private keys (skip .pub)
for f in "$HM"/.ssh/id_* /root/.ssh/id_* /etc/ssh/ssh_host_*_key; do
  [ -f "$f" ] || continue
  case "$f" in *.pub) continue;; esac
  [ -r "$f" ] && high "private key readable: $f"
done
# 2) projected SA tokens beyond the default path (audience-bound; often privileged)
if [ -d /var/run/secrets ] && [ "$FINDAVAIL" -eq 1 ]; then
  for t in $(find /var/run/secrets -maxdepth 4 -type f -name token 2>/dev/null); do
    case "$t" in
      */kubernetes.io/serviceaccount/token) say "default SA token present: $t (expected)" ;;
      *) high "extra projected token: $t — audience-bound token, frequently more privileged than the pod's own SA" ;;
    esac
  done
fi
# 3) content scan of config/env files for secret-looking values (MASKED preview)
# PAT stays ERE without interval quantifiers ({n}) so it also runs under busybox grep.
PAT='AKIA|ASIA|BEGIN [A-Z ]*PRIVATE KEY|ghp_|gho_|github_pat_|xox[baprs]-|AIza|eyJ[A-Za-z0-9]|password|passwd|secret|token|api[_-]?key|client[_-]?secret'
SCANDIRS="/etc /config /app /opt /srv /var/run/configmaps $HM"
if [ "$FINDAVAIL" -eq 1 ]; then
  CFGF=$(find $SCANDIRS -maxdepth 4 -type f \( -name '*.env' -o -name '*.properties' -o -name '*.conf' -o -name '*.cfg' -o -name '*.ini' -o -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o -name '*.toml' \) 2>/dev/null | head -200)
  HITS=0
  for cf in $CFGF; do
    [ -r "$cf" ] || continue
    # no -a (busybox grep lacks it); we only scan text config files anyway.
    if grep -Eiq "$PAT" "$cf" 2>/dev/null; then
      HITS=$((HITS+1))
      # key/value split done with cut + POSIX parameter expansion (no sed -E).
      grep -Ein "$PAT" "$cf" 2>/dev/null | head -3 | while IFS= read -r ln; do
        rest=${ln#*:}                                   # drop grep's "N:" line-number prefix
        key=$(printf '%s' "$rest" | cut -d= -f1 | cut -d: -f1 | cut -c1-40)
        val=${rest#"$key"}; val=${val#[:=]}; val=${val# }   # strip key, one delimiter, one space
        printf '  [HIGH] hardcoded secret candidate: %s : %s = %s\n' "$cf" "$key" "$(mask "$val")"
      done
    fi
  done
  if [ "$HITS" -gt 0 ]; then H=$((H+HITS)); say "$HITS config file(s) held secret-looking values (masked above) — rotate anything real"; else say "no secret-looking values in scanned config files"; fi
else
  note "find unavailable: config-file credential scan skipped"
fi

# ---------------------------------------------------------------- R. egress map
# Pods should NOT have uniform reach to internal/external resources. This maps
# this pod's outbound dependencies and lateral-movement surface: live sockets +
# process tree, the service endpoints declared in its env/config (paired with any
# credentials section Q flagged), and — under NET_PROBE — which of those endpoints
# are actually REACHABLE (a data-plane check of segmentation / NetworkPolicy).
# Read-only: it lists sockets and makes TCP connect-and-close probes, no payload.
hdr "R. EGRESS & LATERAL-MOVEMENT MAP"

# url-or-host[:port] -> "host port" (port guessed from scheme when absent). Pure
# POSIX parameter expansion — no sed/awk — so it runs under busybox/dash too.
ep_hostport() {
  _e=$1; _scheme=""
  case "$_e" in *://*) _scheme=${_e%%://*}; _e=${_e#*://};; esac
  _e=${_e##*@}            # drop user:pass@
  _e=${_e%%/*}            # drop /path
  _e=${_e%%\?*}           # drop ?query
  case "$_e" in
    \[*\]*) _h=${_e%%]*}; _h=${_h#\[}; _p=${_e##*]:}; [ "$_p" = "$_e" ] && _p="" ;;  # [ipv6]:port
    *:*) _h=${_e%:*}; _p=${_e##*:} ;;
    *)   _h=$_e; _p="" ;;
  esac
  if [ -z "$_p" ]; then
    case "$_scheme" in
      https|rediss|amqps|ldaps) _p=443 ;; http) _p=80 ;; ftp) _p=21 ;;
      postgres|postgresql) _p=5432 ;; mysql) _p=3306 ;; redis) _p=6379 ;;
      mongodb) _p=27017 ;; amqp) _p=5672 ;; ldap) _p=389 ;; grpc) _p=443 ;; *) _p="" ;;
    esac
  fi
  [ -n "$_h" ] && printf '%s %s' "$_h" "$_p"
}

# R1. live sockets: LISTEN = this pod's exposed ports; ESTAB = active dependencies.
say "live sockets (LISTEN = exposed here; ESTAB = active outbound dependency):"
if have ss; then
  ss -tunap 2>/dev/null | awk 'NR>1' | head -40 | sed 's/^/  /'
elif have netstat; then
  netstat -tunp 2>/dev/null | awk 'NR>2' | head -40 | sed 's/^/  /'
else
  # /proc/net/tcp fallback (always present): decode v4 LISTEN(0A)/ESTAB(01).
  dep_hexip() { _a=${1%:*}; _p=${1#*:}
    printf '%d.%d.%d.%d:%d' \
      0x$(printf '%s' "$_a" | cut -c7-8) 0x$(printf '%s' "$_a" | cut -c5-6) \
      0x$(printf '%s' "$_a" | cut -c3-4) 0x$(printf '%s' "$_a" | cut -c1-2) 0x"$_p"; }
  awk 'NR>1 && ($4=="01"||$4=="0A"){print $4, $2, $3}' /proc/net/tcp 2>/dev/null | head -60 | while read -r st loc rem; do
    if [ "$st" = "0A" ]; then say "LISTEN $(dep_hexip "$loc")"
    else say "ESTAB  $(dep_hexip "$loc") -> $(dep_hexip "$rem")"; fi
  done
  V6=$(awk 'NR>1 && $4=="01"' /proc/net/tcp6 2>/dev/null | wc -l)
  [ "${V6:-0}" -gt 0 ] && say "(+ $V6 established IPv6 connection(s) in /proc/net/tcp6 — not decoded)"
fi

# R2. process tree — attribute sockets / spot unexpected binaries.
if have ps; then
  say "process tree:"
  { ps -eo pid,ppid,user,args 2>/dev/null || ps aux 2>/dev/null; } | head -25 | sed 's/^/  /'
else
  say "process list (ps absent; from /proc):"
  for p in /proc/[0-9]*; do
    c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-80)
    [ -n "$c" ] && say "${p#/proc/} $c"
  done | head -25
fi

# R3. declared service endpoints in env + config (downstream dependencies).
URLPAT='(https?|redis|rediss|amqps?|mongodb|postgresql|postgres|mysql|grpc|ldaps?|ftp)://[A-Za-z0-9._~:@%/?#=&+-]+|[A-Za-z0-9._-]+\.svc(\.cluster\.local)?(:[0-9]+)?|[A-Za-z0-9._-]+:[0-9][0-9][0-9]?[0-9]?[0-9]?'
say "declared service endpoints (from env + config — this pod's dependencies):"
EPS=$( { env 2>/dev/null; [ "$FINDAVAIL" -eq 1 ] && find $SCANDIRS -maxdepth 4 -type f \( -name '*.env' -o -name '*.properties' -o -name '*.conf' -o -name '*.cfg' -o -name '*.ini' -o -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o -name '*.toml' \) 2>/dev/null -exec cat {} + 2>/dev/null; } \
       | grep -Eio "$URLPAT" 2>/dev/null | sort -u | grep -viE '^(127\.|0\.0\.0\.0|localhost)' | head -40)
if [ -n "$EPS" ]; then printf '%s\n' "$EPS" | sed 's/^/  endpoint: /'; else say "  none parsed"; fi
[ -n "$EPS" ] && say "note: endpoints above may pair with the credentials flagged in section Q — a URL + its secret is a ready-made pivot"

# R4. reachability of declared endpoints (NET_PROBE): the data-plane segmentation
# test. A reachable endpoint that is NOT an intended dependency = weak isolation.
if [ "${NET_PROBE:-1}" != "0" ] && [ -n "$EPS" ]; then
  say "reachability of declared endpoints (connect-only; segmentation check):"
  while IFS= read -r ep; do
    [ -n "$ep" ] || continue
    set -- $(ep_hostport "$ep"); h=$1; p=$2
    { [ -n "$h" ] && isnum "$p"; } || continue
    if tcp_open "$h" "$p" 3; then
      BAN=""
      have curl && BAN=$(curl -skI --max-time 4 "http://$h:$p/" 2>/dev/null | awk 'tolower($1)=="server:"{sub(/\r$/,"");$1="";sub(/^ /,"");print;exit}')
      if [ -n "$BAN" ]; then med "REACHABLE $h:$p [server: $BAN] — reachable dependency; fingerprint for downstream review"
      else med "REACHABLE $h:$p — reachable from this pod (confirm it is an intended dependency)"; fi
    else
      say "blocked  $h:$p (connect failed — segmentation in effect, or host down)"
    fi
  done <<EOF
$EPS
EOF
fi

# R5. explicit targets (OSH_PROBE_TARGETS="host:port,host:port") — lets a driver
# inject a cross-pod reachability matrix to validate NetworkPolicy between pods.
if [ -n "${OSH_PROBE_TARGETS:-}" ] && [ "${NET_PROBE:-1}" != "0" ]; then
  say "explicit target probes (OSH_PROBE_TARGETS — cross-pod segmentation matrix):"
  for tgt in $(printf '%s' "$OSH_PROBE_TARGETS" | tr ',' ' '); do
    h=${tgt%:*}; p=${tgt##*:}; isnum "$p" || continue
    if tcp_open "$h" "$p" 3; then med "REACHABLE $h:$p (explicit target): this pod CAN reach it — expected only if policy allows"
    else say "blocked  $h:$p (explicit target): connection refused/filtered"; fi
  done
fi

# ---------------------------------------------------------------- O. verdict
hdr "O. VERDICT"
say "findings: CRIT=$C HIGH=$H MED=$M LOW=$L"
if [ "$C" -gt 0 ]; then
  say "VERDICT: technical escape / privilege-escalation path EXISTS from this user — address the [CRIT] lines first."
elif [ "$H" -gt 0 ]; then
  say "VERDICT: no one-step escape, but concrete privesc/weakness paths — work the [HIGH] lines in order."
else
  say "VERDICT: no KNOWN technical path from this user. Remaining risk: kernel/runtime 0-days, K8s RBAC over-privilege (check section N outside if curl was missing), mounted secrets, and future config drift. This looks like a properly restricted pod."
fi
say "triage: grep -E 'CRIT|HIGH' report | sort | uniq; every [MED]/[NOTE] line is context for those two tiers"
say "this script made no persistent changes (read-only; the unshare test used a transient namespace)"
exit 0
