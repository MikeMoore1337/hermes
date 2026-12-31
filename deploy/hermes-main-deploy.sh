#!/usr/bin/env bash
# Hermes production deploy endpoint, invoked ONLY via a restricted SSH key.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/bin
umask 077
die() { echo "HERMES_DEPLOY_FAILED: $*" >&2; exit 1; }
# Observe the kernel's monotonic uptime; curl attempts and sleeps share one deadline.
# Never extend the readiness budget by starting another full timeout near its end.
health_monotonic_ms() {
  local uptime whole fraction
  IFS=' ' read -r uptime _ < /proc/uptime || die "monotonic clock unavailable"
  [[ "$uptime" =~ ^[0-9]+\.[0-9]+$ ]] || die "invalid monotonic clock"
  whole="${uptime%%.*}"
  fraction="${uptime#*.}000"
  echo "$((10#$whole * 1000 + 10#${fraction:0:3}))"
}
wait_for_control_center_health() {
  local deadline remaining budget wait_ms max_time http_code reason=not_ready
  local response_file="$work/health-response"
  deadline=$(( $(health_monotonic_ms) + 20000 ))
  while :; do
    systemctl is-active --quiet hermes-control-center.service ||
      die "UI service stopped during readiness"
    remaining=$(( deadline - $(health_monotonic_ms) ))
    (( remaining > 0 )) || die "health readiness timed out: $reason"
    budget=$(( remaining < 3000 ? remaining : 3000 ))
    printf -v max_time '%d.%03d' "$((budget / 1000))" "$((budget % 1000))"
    : > "$response_file"
    if http_code=$(ulimit -f 1024; curl -sS --noproxy '*' --max-time "$max_time" \
      --connect-timeout "$max_time" --max-redirs 0 --max-filesize 1048576 \
      --output "$response_file" --write-out '%{http_code}' \
      http://127.0.0.1:9133/healthz 2>/dev/null); then
      if [[ "$http_code" == 200 ]] && grep -q '[^[:space:]]' "$response_file"; then
        systemctl is-active --quiet hermes-control-center.service ||
          die "UI service stopped during readiness"
        return 0
      fi
      if [[ "$http_code" == 200 ]]; then
        reason=empty_health_response
      else
        reason="HTTP_${http_code:-unknown}"
      fi
    else
      reason=transport_error
    fi
    systemctl is-active --quiet hermes-control-center.service ||
      die "UI service stopped during readiness"
    remaining=$(( deadline - $(health_monotonic_ms) ))
    (( remaining > 0 )) || die "health readiness timed out: $reason"
    wait_ms=$(( remaining < 250 ? remaining : 250 ))
    printf -v max_time '%d.%03d' "$((wait_ms / 1000))" "$((wait_ms % 1000))"
    sleep "$max_time"
  done
}
read -r verb sha digest extra <<< "$SSH_ORIGINAL_COMMAND"
[[ "$verb" == deploy && -z "$extra" && "$sha" =~ ^[a-f0-9]{40}$ && "$digest" =~ ^[a-f0-9]{64}$ ]] || die "invalid command"
[[ "$EUID" == 0 ]] || die "root only"
base=/opt/hermes-agent-owner
ui=/opt/hermes-control-center
short=$(printf %.12s "$sha")
state=/var/lib/hermes-main-deploy/last-success.sha
mkdir -p /var/lib/hermes-main-deploy "$base/releases" "$ui/releases"
exec 9>/run/lock/hermes-main-deploy.lock
flock -n 9 || die "another deploy is running"
# Preserve the explicitly owner-disabled GC module across a source refresh.
# Unrecognized local GC drift is a stop condition, not permission to re-enable it.
gc_path="$base/scripts/h01_docker_gc_safe.py"
owner_disabled_gc_sha256="5ed2c88ef6d0d6eec6f8a07c7628fdd7250b83bfba1edb061a1fa63c251c2fcb"
gc_mode=source
gc_before=""
gc_present=no
verify_gc_file() {
  local file="$1" attrs owner links mode
  [[ -f "$file" && ! -L "$file" ]] || die "unsafe GC file"
  attrs=$(stat -c '%u:%h:%a' -- "$file") || die "GC stat failed"
  IFS=: read -r owner links mode <<< "$attrs"
  [[ "$owner" == "$EUID" && "$links" == 1 && "$mode" =~ ^[0-7]{3,4}$ ]] ||
    die "unsafe GC ownership or links"
  (( (8#$mode & 8#022) == 0 )) || die "unsafe GC permissions"
}
verify_gc_dir() {
  local dir="$1" attrs owner mode
  [[ -d "$dir" && ! -L "$dir" ]] || die "unsafe GC directory"
  attrs=$(stat -c '%u:%a' -- "$dir") || die "GC directory stat failed"
  IFS=: read -r owner mode <<< "$attrs"
  [[ "$owner" == "$EUID" && "$mode" =~ ^[0-7]{3,4}$ ]] ||
    die "unsafe GC directory owner"
  (( (8#$mode & 8#022) == 0 )) || die "unsafe GC directory permissions"
}
gc_hash() {
  local result
  result=$(sha256sum -- "$1") || die "GC hash failed"
  printf '%s' "${result%% *}"
}
gc_prior_checked=no
gc_prior_state_hash=""
gc_prior_receipt_hash=""
verify_gc_receipt_mode() {
  local receipt="$1" count
  count=$(grep -c '^[[:space:]]*GC_MODE' "$receipt" || true)
  case "$count" in
    0)
      # A legacy receipt carries no evidence of the prior mode. Only the exact
      # recognized disabled module establishes a safe effective mode.
      [[ "$gc_mode" == owner_disabled_pinned ]] || die "legacy GC mode unverified"
      ;;
    1)
      if grep -Fxq 'GC_MODE=owner_disabled_pinned' "$receipt"; then
        [[ "$gc_mode" == owner_disabled_pinned ]] || die "GC receipt mode mismatch"
      elif grep -Fxq 'GC_MODE=source' "$receipt"; then
        # The owner may have disabled GC after an ordinary release. This
        # stricter transition is allowed only for the exact pinned stub.
        [[ "$gc_mode" == source || "$gc_mode" == owner_disabled_pinned ]] ||
          die "GC receipt mode mismatch"
      else
        die "GC receipt mode mismatch"
      fi
      ;;
    *) die "ambiguous GC receipt mode" ;;
  esac
}
verify_prior_gc_receipt_unchanged() {
  [[ "$gc_prior_checked" == yes ]] || return 0
  verify_gc_file "$state"
  verify_gc_dir "$base/releases"
  verify_gc_dir "$old_release"
  verify_gc_file "$old_receipt"
  [[ "$(gc_hash "$state")" == "$gc_prior_state_hash" &&
     "$(gc_hash "$old_receipt")" == "$gc_prior_receipt_hash" ]] ||
    die "GC state changed during check"
}
verify_gc_dir "$base"
[[ ! -L "$base/scripts" ]] || die "unsafe scripts directory"
if [[ -d "$base/scripts" ]]; then verify_gc_dir "$base/scripts"; fi
if [[ -e "$gc_path" || -L "$gc_path" ]]; then
  verify_gc_file "$gc_path"
  gc_present=yes
  gc_before=$(gc_hash "$gc_path")
  if [[ "$gc_before" == "$owner_disabled_gc_sha256" ]]; then
    gc_mode=owner_disabled_pinned
  fi
elif [[ -e "$base/scripts" || -L "$base/scripts" || -e "$state" || -L "$state" ]]; then
  die "installed GC module unavailable"
fi

# Check the previous receipt for every delivery, not only an idempotent retry.
# A recorded owner-disabled mode can never become source through source deploy.
if [[ -e "$state" || -L "$state" ]]; then
  verify_gc_file "$state"
  gc_prior_state_hash=$(gc_hash "$state")
  old_sha=$(cat "$state")
  [[ "$old_sha" =~ ^[a-f0-9]{40}$ ]] || die "invalid prior release SHA"
  old_release="$base/releases/main-$old_sha"
  old_receipt="$old_release/.deployment-receipt.txt"
  verify_gc_dir "$base/releases"
  verify_gc_dir "$old_release"
  verify_gc_file "$old_receipt"
  gc_prior_receipt_hash=$(gc_hash "$old_receipt")
  grep -Fxq "SHA=$old_sha" "$old_receipt" || die "GC baseline receipt mismatch"
  if [[ "$gc_mode" == source ]]; then
    verify_gc_dir "$old_release/scripts"
    old_gc="$old_release/scripts/h01_docker_gc_safe.py"
    verify_gc_file "$old_gc"
    [[ "$gc_before" == "$(gc_hash "$old_gc")" ]] || die "unrecognized GC drift"
  fi
  verify_gc_receipt_mode "$old_receipt"
  gc_prior_checked=yes
  verify_prior_gc_receipt_unchanged
elif [[ "$gc_present" == yes && "$gc_mode" == source ]]; then
  die "GC baseline unavailable"
fi

# #1135. Only trusted handler code runs here. Never import the uploaded tree.
panel_proof() {
  /usr/bin/python3 -I -B - "$1" "$2" <<'PY' 2>/dev/null
import hashlib, os, stat, subprocess, sys
from pathlib import Path

def fingerprint(root):
    result = hashlib.sha256()
    for module in ("control_center", "research_scout"):
        folder = root / module
        if not folder.is_dir():
            raise ValueError()
        for path in [folder, *sorted(folder.rglob("*"))]:
            st = path.lstat()
            if st.st_uid or st.st_mode & 0o022 or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise ValueError()
            result.update(os.fsencode(path.relative_to(root)) + b"\0")
            result.update(str(st.st_mode & ~0o200).encode() + b"\0")
            if path.is_file():
                result.update(hashlib.sha256(path.read_bytes()).digest())
    return result.digest()

candidate, live = map(Path, sys.argv[1:])
digest = fingerprint(live)
if live.resolve(strict=True) != live or digest != fingerprint(candidate):
    raise ValueError()
unit = "hermes-control-center.service"
def show(key):
    return subprocess.check_output(["/usr/bin/systemctl", "show", unit, "-p", key, "--value"],
                                   timeout=3).strip()
invocation = show("InvocationID")
pid = int(show("MainPID"))
if (not invocation or pid <= 1 or show("ActiveState") != b"active"
        or show("NeedDaemonReload") != b"no" or show("EnvironmentFiles")
        or Path(f"/proc/{pid}/cwd").resolve(strict=True) != live):
    raise ValueError()
proof = hashlib.sha256(digest + invocation)
if show("WorkingDirectory") != os.fsencode(live.parents[1] / "current") or show("User") != b"hermes-control":
    raise ValueError()
if Path(f"/proc/{pid}/exe").resolve(strict=True) != Path("/usr/bin/python3").resolve(strict=True):
    raise ValueError()
for key in ("ExecStart", "WorkingDirectory", "User", "Group", "FragmentPath", "DropInPaths"):
    proof.update(show(key) + b"\0")
for path in ("/usr/bin/python3", "/var/lib/dpkg/status"):
    proof.update(hashlib.sha256(Path(path).read_bytes()).digest())
# Invalidate on changes to local packages too, including replacements in place.
for root in (Path("/usr/local/lib") / ("python%d.%d" % sys.version_info[:2]) / "dist-packages",
             Path("/usr/lib/python3/dist-packages")):
    for folder, dirs, files in os.walk(root, onerror=lambda e: sys.exit(1)) if root.exists() else ():
        dirs.sort()
        for name in sorted(dirs + files):
            path = Path(folder) / name
            st = path.lstat()
            proof.update(repr((str(path), st.st_ino, st.st_ctime_ns, st.st_size)).encode())
if show("InvocationID") != invocation or int(show("MainPID")) != pid:
    raise ValueError()
print(proof.hexdigest())
PY
}
prior_ui=${old_sha:-}
prior_proof=""
if [[ "$gc_prior_checked" == yes ]] && grep -q '^UI_SHA=' "$old_receipt"; then
  prior_ui=$(sed -n 's/^UI_SHA=//p' "$old_receipt")
  prior_proof=$(sed -n 's/^UI_PROOF=//p' "$old_receipt")
  [[ "$prior_ui" =~ ^[0-9a-f]{40}$ && "$(readlink -f "$ui/current")" == "$ui/releases/main-$prior_ui" ]] ||
    die "panel receipt mismatch"
fi

if [[ -r "$state" && "$(cat "$state")" == "$sha" && \
      -r "$base/releases/main-$sha/.deployment-receipt.txt" && \
      "$(readlink -f "$ui/current")" == "$ui/releases/main-$prior_ui" ]] && \
      grep -Fxq "SHA=$sha" "$base/releases/main-$sha/.deployment-receipt.txt" && \
      systemctl is-active --quiet hermes-control-center.service && \
      [[ "$(curl -fsS --max-time 5 --noproxy '*' --max-redirs 0 --write-out '%{http_code}' http://127.0.0.1:9133/healthz 2>/dev/null)" == ok200 ]]; then
  # The effective GC file and the validated prior receipt must still match.
  [[ "$gc_prior_checked" == yes && "$old_sha" == "$sha" ]] || die "GC baseline unavailable"
  verify_prior_gc_receipt_unchanged
  verify_gc_dir "$base/scripts"
  verify_gc_file "$gc_path"
  [[ "$(gc_hash "$gc_path")" == "$gc_before" ]] || die "GC state changed during check"
  if [[ "$prior_ui" != "$sha" ]]; then
    [[ "$prior_proof" =~ ^[a-f0-9]{64}$ &&
       "$(panel_proof "$old_release" "$ui/releases/main-$prior_ui" || true)" == "$prior_proof" ]] ||
      die "shared panel drift"
  fi
  # A previous receipt cannot vouch for the current unscoped service state.
  systemctl is-active --quiet hermes-agent-sandbox.service && die "unscoped gateway unexpectedly active"
  echo "ALREADY_DEPLOYED=$sha"
  exit 0
fi
# Reserve is not available for release-owned writes. All durable release paths
# must share a filesystem; a split mount needs a separately reviewed budget.
# Margin allows bounded metadata and background writes; external writers are
# not controlled by this transaction.
reserve_bytes=$((5 * 1024 * 1024 * 1024))
margin_bytes=$((64 * 1024 * 1024))
test_log_bytes=$((16 * 1024 * 1024))
disk_guard() {
  local required="$1" path avail device expected=""
  [[ "$required" =~ ^[0-9]+$ ]] || die "invalid disk budget"
  for path in "$base/releases" "$ui/releases" "$(dirname "$state")"; do
    device=$(stat -c '%d' -- "$path") || die "disk filesystem unknown"
    [[ -z "$expected" || "$device" == "$expected" ]] || die "split release filesystem"
    expected="$device"
    avail=$(LC_ALL=C df -B1 --output=avail -- "$path" | tail -1) ||
      die "disk headroom unknown"
    avail="${avail//[[:space:]]/}"
    [[ "$avail" =~ ^[0-9]+$ ]] || die "disk headroom unknown"
    (( avail >= reserve_bytes + margin_bytes + required )) ||
      die "DISK_RESERVE_HOLD"
  done
}
# The incoming archive is capped at 30,000,001 bytes below.
disk_guard 31000000
work=$(mktemp -d "$base/releases/.incoming-$short-XXXXXXXX")
backup="$base/releases/.backup-$short-$(date -u +%Y%m%dT%H%M%SZ)"
release="$base/releases/main-$sha"
ui_release="$ui/releases/main-$sha"
updated=""
staged=""
ui_old=""
ui_switched=no
release_created=no
ui_created=no
committed=no
cleanup() {
  result=$?
  if [[ "$committed" != yes ]]; then
    for m in $updated; do
      rm -rf -- "$base/$m"
      if [[ -d "$backup/$m" ]]; then mv -T -- "$backup/$m" "$base/$m"; fi
    done
    if [[ "$ui_switched" == yes ]]; then
      ln -s -- "$ui_old" "$ui/.rollback-$short"
      mv -Tf -- "$ui/.rollback-$short" "$ui/current"
      systemctl restart hermes-control-center.service || true
    fi
    if [[ "$ui_created" == yes ]]; then rm -rf -- "$ui_release"; fi
    if [[ "$release_created" == yes ]]; then rm -rf -- "$release"; fi
  fi
  # Only paths reserved by this transaction, never a preexisting stage.
  for m in $staged; do rm -rf -- "$base/.incoming-$short-$m"; done
  rm -rf -- "$work"
  exit "$result"
}
trap cleanup EXIT
head -c 30000001 > "$work/source.tar.gz"
[[ "$(stat -c %s "$work/source.tar.gz")" -le 30000000 ]] || die "archive too large"
printf '%s  %s\n' "$digest" "$work/source.tar.gz" | sha256sum -c - >/dev/null || die "checksum mismatch"
gzip -t "$work/source.tar.gz" || die "invalid gzip"
set +o pipefail
actual=$(gzip -dc "$work/source.tar.gz" | git get-tar-commit-id 2>/dev/null)
set -o pipefail
[[ "$actual" == "$sha" ]] || die "Git archive SHA mismatch"
block_size=$(stat -f -c '%S' -- "$work") || die "disk block size unknown"
modules=(ops_watch qa_advisor research_scout scripts agent_budget editorial_review knowledge_quality content_research marketing plugins)
ui_modules=(control_center research_scout)
budgets=$(python3 - "$work/source.tar.gz" "$block_size" "${modules[@]}" -- "${ui_modules[@]}" <<'PY'
import sys, tarfile
from pathlib import PurePosixPath
with tarfile.open(sys.argv[1], "r:gz") as tf:
    entries = tf.getmembers()
    block = int(sys.argv[2])
    if not 512 <= block <= 65536 or not entries or len(entries) > 10000 or sum(e.size for e in entries) > 200_000_000:
        raise SystemExit("invalid archive size")
    boundary = sys.argv.index("--", 3)
    modules, ui = sys.argv[3:boundary], sys.argv[boundary + 1:]
    costs = dict.fromkeys(modules + ui, 0)
    source = 0
    names = set()
    directories = set()
    for e in entries:
        p = PurePosixPath(e.name)
        if (not p.parts or p.is_absolute() or ".." in p.parts or not (e.isfile() or e.isdir())
                or (len(p.parts) > 1 and p.parent not in directories)
                or str(p) in names or e.issparse()):
            raise SystemExit("unsafe archive member")
        names.add(str(p))
        if e.isdir():
            directories.add(p)
        # The extracted tree becomes the release by same-device rename.
        # Charge each additional copy, including research_scout in both targets.
        cost = ((e.size + block - 1) // block) * block + max(16384, 4 * block)
        source += cost
        if p.parts and p.parts[0] in costs:
            costs[p.parts[0]] += cost
    if not all(costs.values()):
        raise SystemExit("missing copy source")
    print(source, sum(costs[name] for name in ui), *(costs[name] for name in modules))
PY
) || die "archive budget invalid"
read -r -a costs <<< "$budgets"
source_budget=${costs[0]}
ui_budget=${costs[1]}
module_costs=("${costs[@]:2}")
[[ ${#module_costs[@]} == ${#modules[@]} ]] || die "archive budget invalid"
for cost in "$source_budget" "$ui_budget" "${module_costs[@]}"; do
  [[ "$cost" =~ ^[1-9][0-9]*$ ]] || die "archive budget invalid"
done
remaining=$ui_budget
for cost in "${module_costs[@]}"; do remaining=$((remaining + cost)); done
disk_guard "$((source_budget + remaining + test_log_bytes))"
mkdir "$work/src"
tar -xzf "$work/source.tar.gz" -C "$work/src" --no-same-owner --no-same-permissions
cd "$work/src"
disk_guard "$((remaining + test_log_bytes))"
for m in ops_watch qa_advisor research_scout scripts agent_budget editorial_review knowledge_quality content_research marketing plugins control_center; do
  [[ -d "$m" ]] || die "missing module $m"
done
# The uploaded source is untrusted until validated. NEVER execute its Python as root.
# systemd-run creates an ephemeral non-root user with a separate network namespace,
# no privilege escalation, read-only host filesystem, and explicit resource limits.
# Git tar paths inherit the root process umask 077 on extraction. Without
# normalizing file/dir *read* bits, DynamicUser cannot open validation scripts.
# Source remains root-owned and non-writable by the transient sandbox user.
chmod 0755 "$work" "$work/src"
chmod -R a+rX,go-w "$work/src"
isolated_python() {
  # Short checks retain DynamicUser. The full suite needs the real openat2
  # syscall, which RestrictSUIDSGID blocks when DynamicUser is enabled.
  local runtime_max_sec=240
  local -a sandbox_identity=(-p DynamicUser=yes)
  local -a sandbox_scratch=(-p PrivateTmp=yes)
  local -a sandbox_environment=()
  local -a python_args=("$@")
  if [[ "${1:-}" == "--full-unit-suite" ]]; then
    shift
    runtime_max_sec=840
    [[ "$(id -u nobody 2>/dev/null)" == 65534 &&
       "$(id -g nobody 2>/dev/null)" == 65534 ]] ||
      die "non-root unit-test identity unavailable"

    # A CacheDirectory on the same path can mask TemporaryFileSystem.
    # A root-owned mountpoint in this deployment's work directory needs
    # no persistent directory or writable bind mount from the host.
    local test_home="$work/test-home"
    mkdir -m 0700 -- "$test_home" || return 1
    sandbox_identity=(-p DynamicUser=no -p User=65534 -p Group=65534
                      -p RestrictSUIDSGID=no -p CapabilityBoundingSet=)
    sandbox_scratch=(-p PrivateTmp=no
                     -p "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=128M,mode=1777 /var/tmp:rw,nosuid,nodev,size=128M,mode=1777 $test_home:rw,nosuid,nodev,size=64M,mode=0700,uid=65534,gid=65534")
    sandbox_environment=(-E "HOME=$test_home")
    python_args=(-c '
import os
import stat
import sys

home = os.environ["HOME"]
mounts = set()
with open("/proc/self/mountinfo", encoding="utf-8") as mountinfo:
    for line in mountinfo:
        mount, details = line.split(" - ", 1)
        if details.split()[0] == "tmpfs":
            mounts.add(mount.split()[4])
devices = set()
for path, limit in (("/tmp", 128 << 20), ("/var/tmp", 128 << 20), (home, 64 << 20)):
    if path not in mounts:
        raise SystemExit("FULL_SUITE_SCRATCH_INVALID")
    info = os.statvfs(path)
    device = os.stat(path).st_dev
    if not 0 < info.f_blocks * info.f_frsize <= limit or device in devices:
        raise SystemExit("FULL_SUITE_SCRATCH_INVALID")
    devices.add(device)
owner = os.stat(home)
if (owner.st_uid, owner.st_gid, stat.S_IMODE(owner.st_mode)) != (65534, 65534, 0o700):
    raise SystemExit("FULL_SUITE_SCRATCH_INVALID")
os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
' "$@")
  fi
  systemd-run --wait --collect --pipe --quiet \
    "${sandbox_identity[@]}" -p "WorkingDirectory=$work/src" \
    -p PrivateNetwork=yes -p NoNewPrivileges=yes \
    -p ProtectSystem=strict -p ProtectHome=yes "${sandbox_scratch[@]}" \
    -p PrivateDevices=yes -p MemoryMax=1G -p TasksMax=128 \
    -p "RuntimeMaxSec=$runtime_max_sec" -E PYTHONDONTWRITEBYTECODE=1 \
    "${sandbox_environment[@]}" /usr/bin/python3 "${python_args[@]}"
}
isolated_python scripts/validate_repo.py || die "repo validation failed"
isolated_python scripts/check_policy_index.py || die "policy check failed"
isolated_python scripts/check_markdown_links.py || die "markdown links failed"
# The 2-vCPU production host reached its 240s deadline on 2026-11-01
# (3215 tests), then its 360s deadline on 2026-11-06 (3674 tests,
# release run 42272349433). The suite remains mandatory and isolated.
# Use a bounded 840s suite-only budget, preserving all other safeguards.
# On failure, print only allowlisted unittest summary lines: the arbitrary
# fixture stdout/HTTP payload stays in the root-only on-host test log.
# Bound the persistent output file written by the foreground systemd-run client.
# The transient unit already has bounded tmpfs scratch and a runtime limit.
(ulimit -f 16384; isolated_python --full-unit-suite -m unittest discover -s tests -q) > "$work/tests.log" 2>&1 || {
  grep -E '^(FAIL:|ERROR:|FAILED|Ran [0-9]+ tests|OK( |$)|FULL_SUITE_SCRATCH_INVALID$)' "$work/tests.log" |
    tail -20 >&2 || :
  echo "OFFLINE_UNIT_SUITE_FAILED_OR_TIMED_OUT" >&2
  die "non-root offline tests failed"
}
# WSS integration tests use a separate pinned CI venv; the isolated host
# stdlib test run may legitimately report OK (skipped=N).
grep -Eq '^OK( \(skipped=[0-9]+\))?$' "$work/tests.log" || die "unit test status missing"
grep '^Ran [0-9]* tests' "$work/tests.log" | tail -1
systemctl is-active --quiet hermes-agent-sandbox.service && die "unscoped gateway unexpectedly active"
# The approved H-01 read-only one-shot needs the dedicated CONNECT proxy.
# Allow an already-running proxy only when the dedicated OS egress guard passes.
if systemctl is-active --quiet hermes-cloudflare-proxy.service; then
  systemctl is-active --quiet hermes-cloudflare-network-guard.service || die "agent guard inactive"
  /usr/bin/python3 "$base/scripts/ensure_cloudflare_egress.py" --check >/dev/null ||
    die "active agent proxy has unverified egress boundary"
fi
for u in hermes-ops-watch.service hermes-ops-alerts.service hermes-qa-watch.service hermes-research-scout.service hermes-h01-ops-agent.service; do
  for attempt in 1 2 3 4 5; do
    systemctl is-active --quiet "$u" || break
    sleep 3
  done
  systemctl is-active --quiet "$u" && die "service busy: $u"
done
[[ -f "$work/src/scripts/h01_docker_gc_safe.py" &&
   ! -L "$work/src/scripts/h01_docker_gc_safe.py" ]] || die "release GC module unavailable"
[[ ! -e "$release" && ! -e "$ui_release" ]] || die "release path already exists"
verify_prior_gc_receipt_unchanged
disk_guard "$remaining"
mv -T -- "$work/src" "$release"
release_created=yes
mkdir -m 0700 "$backup"
for i in "${!modules[@]}"; do
  m=${modules[i]}
  [[ ! -e "$base/.incoming-$short-$m" && ! -L "$base/.incoming-$short-$m" ]] ||
    die "incoming module path already exists"
  disk_guard "$remaining"
  staged="$m $staged"
  cp -a -- "$release/$m" "$base/.incoming-$short-$m"
  remaining=$((remaining - module_costs[i]))
  disk_guard "$remaining"
  if [[ "$m" == scripts ]]; then
    verify_prior_gc_receipt_unchanged
    if [[ "$gc_present" == yes ]]; then
      verify_gc_file "$gc_path"
      [[ "$(gc_hash "$gc_path")" == "$gc_before" ]] || die "GC changed during deploy"
      if [[ "$gc_mode" == owner_disabled_pinned ]]; then
        cp -a -- "$gc_path" "$base/.incoming-$short-$m/h01_docker_gc_safe.py"
        verify_gc_file "$base/.incoming-$short-$m/h01_docker_gc_safe.py"
        [[ "$(gc_hash "$base/.incoming-$short-$m/h01_docker_gc_safe.py")" == "$gc_before" &&
           "$(gc_hash "$gc_path")" == "$gc_before" ]] || die "GC preservation failed"
      fi
    elif [[ -e "$gc_path" || -L "$gc_path" ]]; then
      die "GC appeared during deploy"
    fi
  fi
  if [[ -d "$base/$m" ]]; then mv -T -- "$base/$m" "$backup/$m"; fi
  updated="$m $updated"
  mv -T -- "$base/.incoming-$short-$m" "$base/$m"
done
disk_guard "$ui_budget"
ui_old=$(readlink -f "$ui/current")
actual_ui=$sha
reuse=no
if [[ ! -e /var/lib/hermes-main-deploy/force-full-ui && ! -L /var/lib/hermes-main-deploy/force-full-ui &&
      "$prior_proof" =~ ^[a-f0-9]{64}$ && "$ui_old" == "$ui/releases/main-$prior_ui" &&
      "$prior_ui" != "$sha" ]]; then
  prior_distinct=$(sed -n 's/^PREVIOUS_UI=//p' "$old_receipt")
  panel_backup=$(sed -n 's/^BACKUP=//p' "$base/releases/main-$prior_ui/.deployment-receipt.txt")
  if [[ "$panel_backup" =~ ^"$base/releases/.backup-${prior_ui:0:12}-"[0-9]{8}T[0-9]{6}Z$ &&
        -d "$panel_backup/scripts" && ! -L "$panel_backup" &&
        "$prior_distinct" =~ ^"$ui/releases/main-"[a-f0-9]{40}$ && "$prior_distinct" != "$ui_old" &&
        -d "$prior_distinct" && ! -L "$prior_distinct" && -d "$base/releases/${prior_distinct##*/}" &&
        -d "$base/releases/main-$prior_ui" &&
        "$(panel_proof "$release" "$ui_old" || true)" == "$prior_proof" ]]; then
    actual_ui=$prior_ui
    ui_old=$prior_distinct
    reuse=yes
  fi
fi
if [[ "$reuse" == no ]]; then
mkdir -m 0755 "$ui_release"
ui_created=yes
cp -a -- "$release/control_center" "$ui_release/"
# H-03 owner review consumes the existing read-only Research Scout packet.
cp -a -- "$release/research_scout" "$ui_release/"
disk_guard 0
chown -R root:root "$ui_release"
chmod -R a+rX,go-w "$ui_release"
# Verify imports exactly as the UI service starts: cwd-based python -m,
# without the PYTHONPATH override which previously concealed missing siblings.
runuser -u hermes-control -- sh -c 'cd "$1" && /usr/bin/python3 -c "import control_center.server; import research_scout.report_view"' sh "$ui_release"
ln -s -- "$ui_release" "$ui/.incoming-$short"
mv -Tf -- "$ui/.incoming-$short" "$ui/current"
ui_switched=yes
systemctl restart hermes-control-center.service
fi
wait_for_control_center_health
for u in hermes-discovery.timer hermes-ops-watch.timer hermes-ops-alerts.timer hermes-qa-watch.timer hermes-research-scout.timer hermes-control-center-snapshot.timer; do
  systemctl is-active --quiet "$u" || die "timer unhealthy: $u"
done
systemctl is-active --quiet hermes-agent-sandbox.service && die "unscoped gateway unexpectedly enabled"
if systemctl is-active --quiet hermes-cloudflare-proxy.service; then
  systemctl is-active --quiet hermes-cloudflare-network-guard.service || die "agent guard lost"
  /usr/bin/python3 "$base/scripts/ensure_cloudflare_egress.py" --check >/dev/null ||
    die "active agent proxy drifted during deploy"
fi
# A successful receipt must reflect the effective protection after the swap.
verify_prior_gc_receipt_unchanged
verify_gc_dir "$base/scripts"
verify_gc_file "$gc_path"
if [[ "$gc_mode" == owner_disabled_pinned ]]; then
  [[ "$(gc_hash "$gc_path")" == "$owner_disabled_gc_sha256" ]] || die "GC changed after swap"
else
  verify_gc_dir "$release/scripts"
  verify_gc_file "$release/scripts/h01_docker_gc_safe.py"
  [[ "$(gc_hash "$gc_path")" == "$(gc_hash "$release/scripts/h01_docker_gc_safe.py")" ]] ||
    die "GC changed after swap"
fi
disk_guard 0
printf 'SHA=%s\nARCHIVE_SHA256=%s\nPREVIOUS_UI=%s\nBACKUP=%s\nRESIDENT_ACTIVATED=no\nGC_MODE=%s\n' "$sha" "$digest" "$ui_old" "$backup" "$gc_mode" > "$release/.deployment-receipt.txt"
[[ "$(readlink -f "$ui/current")" == "$ui/releases/main-$actual_ui" ]] || die "panel link drift"
proof=$(panel_proof "$release" "$ui/releases/main-$actual_ui" || echo unavailable)
disk_guard 0
if [[ "$reuse" == yes && "$proof" != "$prior_proof" ]]; then die "panel changed during reuse"; fi
printf 'UI_SHA=%s\nUI_PROOF=%s\nUI_REUSED=%s\nPREVIOUS_SOURCE=%s\n' "$actual_ui" "$proof" "$reuse" "${old_sha:-}" >> "$release/.deployment-receipt.txt"
echo "PANEL_SHA=$actual_ui REUSED=$reuse UI_COPY_BUDGET=$ui_budget"
chmod -R a-w "$release"
printf '%s\n' "$sha" > "$work/last-success.sha"
install -m 0600 "$work/last-success.sha" "$state"
committed=yes
echo "PRODUCTION_DEPLOYED=$sha"
