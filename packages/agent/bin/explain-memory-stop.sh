#!/bin/sh
# ExecStopPost of tokentimer-agent.service. Counters cover the whole run,
# including child processes. They cannot identify what killed the agent.

cgroup="/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)"
if [ -r "$cgroup/memory.max" ]; then
  limit=$(cat "$cgroup/memory.max" 2>/dev/null)
  # A parent cgroup or host OOM may increment oom_kill without incrementing oom.
  kills=$(sed -n 's/^oom_kill //p' "$cgroup/memory.events" 2>/dev/null)
  at_limit=$(sed -n 's/^oom //p' "$cgroup/memory.events" 2>/dev/null)
else
  # cgroup v1 has only a count of refused requests, including file cache.
  cgroup="/sys/fs/cgroup/memory$(sed -n 's/^[0-9]*:memory://p' /proc/self/cgroup 2>/dev/null)"
  limit=$(cat "$cgroup/memory.limit_in_bytes" 2>/dev/null)
  kills=$(sed -n 's/^oom_kill //p' "$cgroup/memory.oom_control" 2>/dev/null)
  at_limit=$(cat "$cgroup/memory.failcnt" 2>/dev/null)
fi
advice="Check the agent journal for the cause of the abort."
case "$limit" in
  # On cgroup v1 the unlimited value is LONG_MAX rounded down to a page.
  max|92233720368547?????) limit="unlimited" ;;
  *[!0-9]*|"") limit="unknown" ;;
  *)
    limit="$((limit / 1048576)) MiB"
    advice="If the service needs more memory, re-run install-agent.sh with your original options and --memory-max SIZE."
    ;;
esac

if [ "${EXIT_STATUS:-}" = KILL ] && [ "${kills:-0}" -gt 0 ]; then
  if [ "${at_limit:-0}" -ge "$kills" ] && [ "$limit" != unlimited ]; then
    reason="the service reached its memory limit ($limit) during this run"
    advice="Check the kernel journal before changing the limit. An earlier kill may have affected only a child process."
  else
    reason="the kernel killed a process in this service during this run"
    advice="Check the kernel journal for memory pressure on the host or a parent cgroup before changing the service memory limit."
  fi
elif [ "${EXIT_STATUS:-}" = ABRT ]; then
  reason="the Node.js process aborted, usually because its heap was full (service memory limit: $limit)"
else
  exit 0
fi

echo "tokentimer-agent: stopped: $reason. systemd restarts it, and undelivered job results stay on disk. $advice"
exit 0
