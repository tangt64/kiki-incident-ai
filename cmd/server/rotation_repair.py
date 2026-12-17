"""고정된 logrotate 설정을 점검하고 동일한 중복 정의 하나만 격리한다."""
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

KEEP_LATER = False
ROOT = Path("/etc")
BINARY = "/usr/sbin/logrotate"


def verify(conf):
    proc = subprocess.run([BINARY, "-d", "-s", "/dev/null", str(conf)],
                          env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
                          capture_output=True, timeout=12)
    return proc.returncode, proc.stderr.decode("utf8", "replace")


def safe(path, directory=False):
    meta = path.lstat()
    valid = stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode)
    if not valid or meta.st_uid or meta.st_mode & 0o022:
        raise ValueError("unsafe")
    if not directory and (meta.st_nlink != 1 or meta.st_size > 524288):
        raise ValueError("unsafe")
    return meta


def snapshot(conf, folder):
    digest = hashlib.sha256()
    files = {}
    entries = sorted(folder.iterdir())
    if len(entries) > 512:
        raise ValueError("size")
    for p in [conf] + entries:
        meta = safe(p)
        data = p.read_bytes()
        digest.update(repr((str(p), meta.st_ino, meta.st_mtime_ns, meta.st_mode, len(data))).encode())
        digest.update(data)
        files[p] = data
    return digest.hexdigest(), files


def literal_header(data):
    # 첫 블록에 나열된 절대 경로만 다룬다. 와일드카드·인용·다중 블록은 보류한다.
    if data.count(b"{") != 1 or data.count(b"}") != 1 or not data.rstrip().endswith(b"}"):
        return None
    header, body = data.split(b"{", 1)
    paths = header.split()
    if not paths or len(set(paths)) != len(paths):
        return None
    if any(not re.fullmatch(rb"/var/log/[a-zA-Z0-9_/.-]+", p) or b".." in p or b"//" in p for p in paths):
        return None
    return [p.decode("ascii") for p in paths], b"{" + body


def candidate(conf, folder, files, output):
    errors = [line for line in output.splitlines() if line.startswith("error:")]
    pattern = r"error: ([\w.-]+):(\d+) duplicate log entry for (/var/log/[A-Za-z0-9_./-]+)"
    hits = [re.fullmatch(pattern, line) for line in errors]
    hits = [m for m in hits if m]
    if not hits or len({m[1] for m in hits}) != 1:
        return None
    drop = folder / hits[0][1]
    logs = [m[3] for m in hits]
    if len(logs) != len(set(logs)) or any(not re.fullmatch(pattern, line) and
            line != "error: found error in file " + drop.name + ", skipping" for line in errors):
        return None
    loaded = re.findall(r"^reading config file ([A-Za-z0-9_.-]+)$", output, re.M)
    if loaded.count(drop.name) != 1 or drop not in files:
        return None
    parsed = literal_header(files[drop])
    if not parsed or not set(logs).issubset(parsed[0]):
        return None
    owners = []
    for name in loaded[:loaded.index(drop.name)]:
        path = folder / name
        if path not in files:
            continue
        prior = literal_header(files[path])
        if prior and set(logs).intersection(prior[0]):
            owners.append((path, prior[0]))
    if len(owners) != 1 or set(owners[0][1]).intersection(parsed[0]) != set(logs):
        return None
    keep = owners[0][0]
    if KEEP_LATER:
        keep, drop = drop, keep
        parsed = literal_header(files[drop])
    rest = [p for p in parsed[0] if p not in logs]
    if rest:
        replacement = " ".join(rest).encode("ascii") + b" " + parsed[1]
    elif KEEP_LATER:
        replacement = b"# Duplicate log paths managed by " + keep.name.encode("ascii") + b" (KIKI OS).\n"
    else:
        return None
    # 복제본에서 전체 구성 검사를 먼저 수행한다. 원본 경로가 중복된 include는 처리하지 않는다.
    inc = rb"(?m)^[ \t]*include[ \t]+" + re.escape(os.fsencode(folder)) + rb"[ \t]*$"
    if len(re.findall(inc, files[conf])) != 1:
        return None
    with tempfile.TemporaryDirectory(prefix="kiki-rotation-") as temp:
        clone = Path(temp) / "logrotate.d"
        clone.mkdir(mode=0o700)
        for p, data in files.items():
            if p != conf:
                (clone / p.name).write_bytes(replacement if p == drop else data)
        check = Path(temp) / "logrotate.conf"
        check.write_bytes(re.sub(inc, b"include " + os.fsencode(clone), files[conf]))
        rc, result = verify(check)
        if rc or "reading config file " + drop.name + "\n" not in result or "error:" in result:
            return None
    return keep, drop, logs, rest, replacement


def copy_preserving(src, dest):
    subprocess.run(["/usr/bin/cp", "--preserve=all", "--", str(src), str(dest)],
                   check=True, capture_output=True, timeout=5)
    st, new = safe(src), safe(dest)
    if (st.st_mode, st.st_gid) != (new.st_mode, new.st_gid):
        raise ValueError("metadata")
    if src.read_bytes() != dest.read_bytes():
        raise ValueError("backup")
    for key in os.listxattr(src):
        if os.getxattr(src, key) != os.getxattr(dest, key):
            raise ValueError("attributes")


def policy_summary(conf, folder, data):
    # 명시된 설정만 표시한다. 실행 스크립트와 그 인수는 반환하지 않는다.
    before = conf.split(b"include " + os.fsencode(folder), 1)[0]
    def directives(raw):
        result = []
        for line in raw.decode("utf8", "replace").splitlines():
            value = " ".join(line.split())
            if value in ("postrotate", "prerotate", "firstaction", "lastaction", "preremove"):
                break
            if re.fullmatch(r"(?:daily|weekly|monthly|yearly|hourly|rotate [0-9]+|delaycompress|compress|nocompress|notifempty|dateext|create [0-7]{3,4}(?: [a-zA-Z0-9_-]+){0,2})", value):
                result.append(value)
        return ", ".join(result) or "명시 없음"
    return {"defaults": directives(before), "original": directives(data.split(b"{", 1)[1])}


def selective(conf, folder, files, output, fingerprint, expected):
    choice = candidate(conf, folder, files, output)
    if not choice:
        return {"state": "manual"}
    keep, drop, logs, rest, replacement = choice
    plan = dict(state="preview", keep=str(keep), remove=str(drop), log=", ".join(logs),
                remaining=", ".join(rest) or "없음 · 중복 블록 전체를 안내 주석으로 대체", digest=fingerprint,
                defaults=policy_summary(files[conf], folder, files[keep])["defaults"],
                retained=policy_summary(files[conf], folder, files[keep])["original"],
                previous=policy_summary(files[conf], folder, files[drop])["original"])
    if not expected:
        return plan
    private = Path(tempfile.mkdtemp(prefix=".kiki-rotation-", dir=ROOT))
    backup, stage = private / drop.name, private / "updated"
    if backup == stage:
        return {"state": "manual"}
    copy_preserving(drop, backup)
    copy_preserving(drop, stage)
    with stage.open("wb") as f:
        f.write(replacement)
        f.flush()
        os.fsync(f.fileno())
    if snapshot(conf, folder)[0] != expected or backup.read_bytes() != files[drop]:
        return {"state": "changed"}
    plan["backup"] = str(backup)
    def abort(*_):
        raise InterruptedError()
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, abort)
    try:
        os.replace(stage, drop)
        rc, result = verify(conf)
        desired = dict(files)
        desired[drop] = replacement
        if rc or "error:" in result or snapshot(conf, folder)[1] != desired:
            raise ValueError("validation")
        plan["state"] = "verified"
    except BaseException:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        plan["state"] = "rollback_failed"
        try:
            safe(drop)
            if drop.read_bytes() == replacement and backup.read_bytes() == files[drop]:
                os.replace(backup, drop)
                if snapshot(conf, folder)[1] == files:
                    plan["state"] = "rolled_back"
        except Exception:
            pass
    return plan


def repair(expected):
    conf, folder = ROOT / "logrotate.conf", ROOT / "logrotate.d"
    safe(ROOT, True)
    safe(folder, True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fingerprint, files = snapshot(conf, folder)
        if expected and expected != fingerprint:
            return {"state": "changed"}
        rc, output = verify(conf)
        if not rc:
            return {"state": "clean"}
        matches = re.findall(r"duplicate log entry for (/[A-Za-z0-9_./-]+)\s*$", output, re.M)
        if KEEP_LATER or len(matches) != 1:
            return selective(conf, folder, files, output, fingerprint, expected)
        log = matches[0]
        # 대상 파일 전체가 동일한 단일 블록이어야 한다. 전역 정책과 스크립트는 제외한다.
        candidates = []
        for p, data in files.items():
            if p == conf or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", p.name):
                continue
            text = data.decode("utf8", "replace")
            lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
            if not re.fullmatch(re.escape(log) + r"\s*\{[^{}]*\}", "\n".join(lines)):
                continue
            if re.search(r"\b(?:include|prerotate|postrotate|firstaction|lastaction|preremove|endscript)\b", text):
                continue
            if "reading config file " + p.name + "\n" in output:
                candidates.append(p)
        if len(candidates) != 2 or files[candidates[0]] != files[candidates[1]]:
            return selective(conf, folder, files, output, fingerprint, expected)
        keep, drop = sorted(candidates, key=lambda p: output.index("reading config file " + p.name + "\n"))
        plan = dict(state="preview", keep=str(keep), remove=str(drop), log=log, digest=fingerprint)
        if not expected:
            return plan
        if snapshot(conf, folder)[0] != expected:
            return {"state": "changed"}
        # 동일 파일시스템의 비공개 경로로 이동하여 소유권, ACL, SELinux 문맥을 보존한다.
        backup = Path(tempfile.mkdtemp(prefix=".kiki-rotation-", dir=ROOT)) / drop.name
        plan["backup"] = str(backup)
        def abort(*_):
            raise InterruptedError()
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, abort)
        try:
            os.rename(drop, backup)
            if backup.read_bytes() != files[drop] or verify(conf)[0] != 0:
                raise ValueError("validation")
            remaining = dict(files)
            del remaining[drop]
            if snapshot(conf, folder)[1] != remaining:
                raise ValueError("drift")
            plan["state"] = "verified"
        except BaseException:
            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, signal.SIG_IGN)
            plan["state"] = "rollback_failed"
            try:
                # 외부에서 새로 만든 파일을 덮어쓰지 않는다.
                os.link(backup, drop)
                backup.unlink()
                if snapshot(conf, folder)[1] == files:
                    plan["state"] = "rolled_back"
            except Exception:
                pass
        return plan
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        print(json.dumps(repair(sys.argv[1] if len(sys.argv) == 2 else "")))
    except Exception:
        print(json.dumps({"state": "unavailable"}))
