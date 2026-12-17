import json, os, pathlib, subprocess, sys, time

def output(*args):
    return subprocess.check_output(args, timeout=4, stderr=subprocess.DEVNULL).decode().strip()

pod = sys.argv[1]
info, = json.loads(output("podman", "pod", "inspect", pod))
assert info["Id"] == pod
ids = [c["Id"] for c in info["Containers"]]
ns = output("podman", "inspect", "--format", "{{.NetworkSettings.SandboxKey}}", info["InfraContainerID"])
assert ns.startswith("/run/user/%d/netns/" % os.getuid())
boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
events = {}
for path in pathlib.Path("/proc").glob("[0-9]*/cmdline"):
    try:
        if path.stat().st_uid != os.getuid() or os.readlink(path.parent/"exe") != "/usr/bin/pasta":
            continue
        args = path.read_bytes().decode().split("\0")
        if "--netns" not in args or args[args.index("--netns")+1] != ns:
            continue
        pid = path.parent.name
        start = int((path.parent/"stat").read_text().split()[21])/os.sysconf("SC_CLK_TCK")
        logs = output("journalctl", "--user", "-b", "--since=-24h", "-p", "warning", "-n", "2000",
                      "-q", "-o", "json", "--output-fields=_PID", "_COMM=pasta", "_PID="+pid)
        for line in logs.splitlines():
            row = json.loads(line)
            if row["_BOOT_ID"] == boot and int(row["__MONOTONIC_TIMESTAMP"]) > (start+1)*1e6:
                events[row["__REALTIME_TIMESTAMP"]] = pid
    except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError):
        continue
print(json.dumps(dict(pod=pod, ids=ids, events=events)))
