#!/bin/sh
# ExecStopPost of tokentimer-agent.service: says in the journal when the agent
# stopped because of memory. systemd sets EXIT_STATUS. Never fails the stop.

cgroup="/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)"
if [ -r "$cgroup/memory.max" ]; then
  limit=$(cat "$cgroup/memory.max" 2>/dev/null)
  # oom_kill counts every kernel kill, oom only those at this service's own limit.
  kills=$(sed -n 's/^oom_kill //p' "$cgroup/memory.events" 2>/dev/null)
  at_limit=$(sed -n 's/^oom //p' "$cgroup/memory.events" 2>/dev/null)
else
  # cgroup v1, as on RHEL 8. It has no "oom" count, only the refused requests at the
  # limit. File cache can cause some too, so a later host shortage may be misread.
  cgroup="/sys/fs/cgroup/memory$(sed -n 's/^[0-9]*:memory://p' /proc/self/cgroup 2>/dev/null)"
  limit=$(cat "$cgroup/memory.limit_in_bytes" 2>/dev/null)
  kills=$(sed -n 's/^oom_kill //p' "$cgroup/memory.oom_control" 2>/dev/null)
  at_limit=$(cat "$cgroup/memory.failcnt" 2>/dev/null)
fi
advice="If this repeats, raise the limit: re-run install-agent.sh with your original options and --memory-max SIZE."

case "$limit" in
  *[!0-9]*|"") limit="the configured limit" ;;
  *) limit="$((limit / 1048576)) MiB" ;;
esac

if [ "${EXIT_STATUS:-}" = KILL ] && [ "${kills:-0}" -gt 0 ]; then
  if [ "${at_limit:-0}" -gt 0 ]; then
    reason="the kernel killed it at its memory limit ($limit)"
  else
    reason="the kernel killed it because the whole host ran out of memory"
    advice="Free memory on the host: a higher memory limit for the agent does not help."
  fi
elif [ "${EXIT_STATUS:-}" = ABRT ]; then
  reason="the Node.js process aborted, usually because its heap was full (service memory limit: $limit)"
else
  exit 0
fi

echo "tokentimer-agent: stopped: $reason. systemd restarts it, and undelivered job results stay on disk. $advice"
exit 0
