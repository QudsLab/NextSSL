"""Keep NextSSL build caches under a fixed size budget.

Measures every cache NextSSL creates on D:, prints a table with the sum, and (with --apply) removes caches
that are over their limit or older than their maximum age. Refuses to touch a cargo target dir while a
cargo/rustc process is running, so a build in progress is never broken.

    python tools/cache_gc.py            # measure only
    python tools/cache_gc.py --apply    # also delete what is over budget
"""
import argparse, os, shutil, subprocess, sys, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GB = 1024 ** 3
TOTAL_BUDGET_GB = 70

# name, path, max size GB, max age days (0 = no age limit), how to shrink
CACHES = [
    ("cargo target (msvc)", os.path.join(REPO, "target", "debug"), 30, 0, "wipe"),
    ("cargo target (release)", os.path.join(REPO, "target", "release"), 5, 14, "wipe"),
    ("cargo target (other)", os.path.join(REPO, "target"), 3, 14, "old-subdirs"),
    ("C object cache (msvc)", "D:/Dev/nextssl-cache/msvc", 5, 14, "old-files"),
    ("test result cache", "D:/Dev/nextssl-cache/results", 1, 30, "old-files"),
    ("scratch", "D:/Dev/nextssl-cache/tmp", 2, 7, "old-subdirs"),
    ("source collection", os.path.join(REPO, "collection"), 15, 0, "report"),
]


def size(path):
    total = 0
    for dp, _, fs in os.walk(path):
        for f in fs:
            try:
                total += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return total


def newest_mtime(path):
    m = 0.0
    for dp, _, fs in os.walk(path):
        for f in fs:
            try:
                m = max(m, os.lstat(os.path.join(dp, f)).st_mtime)
            except OSError:
                pass
    return m


def build_running():
    out = subprocess.run(["tasklist"], capture_output=True, text=True).stdout.lower()
    return any(p in out for p in ("cargo.exe", "rustc.exe"))


def rmtree(path):
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "rd", "/s", "/q", os.path.normpath(path)], check=False)
    else:
        shutil.rmtree(path, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="delete what is over budget")
    a = ap.parse_args()
    now = time.time()
    rows, total = [], 0
    nested = {os.path.normcase(os.path.abspath(c[1])) for c in CACHES}
    for name, path, max_gb, max_days, how in CACHES:
        if not os.path.isdir(path):
            rows.append((name, 0, max_gb, "absent"))
            continue
        if how == "old-subdirs" and path.endswith("target"):
            # only subdirs not covered by their own row
            subs = [os.path.join(path, d) for d in os.listdir(path)
                    if os.path.normcase(os.path.abspath(os.path.join(path, d))) not in nested]
            s = sum(size(p) if os.path.isdir(p) else os.lstat(p).st_size for p in subs)
        else:
            subs = None
            s = size(path)
        total += s
        action = "ok"
        if how == "report":
            action = "over limit (manual)" if s > max_gb * GB else "ok"
        elif how == "wipe":
            old = max_days and now - newest_mtime(path) > max_days * 86400
            if s > max_gb * GB or old:
                action = "wipe"
        elif how in ("old-subdirs", "old-files"):
            if s > max_gb * GB or max_days:
                action = "prune"
        if a.apply and action in ("wipe", "prune"):
            if "target" in path and build_running():
                action += " SKIPPED (build running)"
            elif action == "wipe":
                rmtree(path)
                action = "wiped"
            else:
                cutoff = now - max_days * 86400 if max_days else now
                items = subs if subs is not None else [os.path.join(dp, f) for dp, _, fs in os.walk(path) for f in fs] \
                    if how == "old-files" else [os.path.join(path, d) for d in os.listdir(path)]
                n = 0
                for p in items:
                    try:
                        m = newest_mtime(p) if os.path.isdir(p) else os.lstat(p).st_mtime
                    except OSError:
                        continue
                    if m < cutoff:
                        rmtree(p) if os.path.isdir(p) else os.remove(p)
                        n += 1
                action = f"pruned {n} items"
        rows.append((name, s, max_gb, action))
    print(f"{'cache':26}{'size GB':>10}{'limit GB':>10}  action")
    for name, s, lim, act in rows:
        print(f"{name:26}{s / GB:>10.1f}{lim:>10}  {act}")
    print(f"{'SUM':26}{total / GB:>10.1f}{TOTAL_BUDGET_GB:>10}")
    if total > TOTAL_BUDGET_GB * GB:
        print(f"WARNING: caches use {total / GB:.1f} GB, over the {TOTAL_BUDGET_GB} GB budget")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
