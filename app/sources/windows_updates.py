from datetime import date, datetime, timedelta, timezone

RELEASES = [
    {"month": "2026-12", "lcu": 10248, "lcuKb": "KB5135566", "hotpatch": 10185, "hotpatchKb": "KB5135659"},
    {"month": "2026-11", "lcu": 9974, "lcuKb": "KB5132061", "hotpatch": 9911, "hotpatchKb": "KB5132043"},
    {"month": "2026-10", "lcu": 9711, "lcuKb": "KB5127648", "hotpatch": None, "hotpatchKb": None},
]
SERVICED_BASES = (26100, 26200, 26300)
STALE_GRACE_DAYS = 7
BEHIND_ROWS = 100

STATUSES = ("current", "hotpatch", "behind1", "behind", "featureOld", "unknown")


def patch_tuesday(year: int, month: int) -> date:
    d = date(year, month, 1)
    first_tue = d + timedelta(days=(1 - d.weekday()) % 7)
    return first_tue + timedelta(days=7)


def next_patch_tuesday(month: str) -> date:
    y, m = (int(x) for x in month.split("-"))
    y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return patch_tuesday(y, m)


def parse_build(os_version: str | None) -> tuple[int, int] | None:
    parts = (os_version or "").strip().split(".")
    if len(parts) < 4:
        return None
    try:
        return int(parts[2]), int(parts[3])
    except ValueError:
        return None


def classify(os_version: str | None, releases: list = RELEASES) -> str:
    b = parse_build(os_version)
    if not b or not releases:
        return "unknown"
    base, ubr = b
    if base < SERVICED_BASES[0]:
        return "featureOld"
    if base not in SERVICED_BASES:
        return "unknown"
    cur = releases[0]
    if ubr >= cur["lcu"]:
        return "current"
    if cur.get("hotpatch") and ubr >= cur["hotpatch"]:
        return "hotpatch"
    if len(releases) > 1:
        prev = releases[1]
        floor = min(x for x in (prev["lcu"], prev.get("hotpatch")) if x)
        if ubr >= floor:
            return "behind1"
    return "behind"


def summarize(devices: list, now: datetime | None = None, releases: list = RELEASES) -> dict:
    now = now or datetime.now(timezone.utc)
    win = [d for d in devices if d.get("operatingSystem") == "Windows"]
    counts = {s: 0 for s in STATUSES}
    behind = []
    for d in win:
        s = classify(d.get("osVersion"), releases)
        counts[s] += 1
        if s in ("behind1", "behind", "featureOld", "unknown"):
            behind.append({"id": d.get("id"), "name": d.get("deviceName"), "osVersion": d.get("osVersion"),
                           "status": s, "lastSync": d.get("lastSyncDateTime"),
                           "user": d.get("userPrincipalName")})
    order = {"behind": 0, "featureOld": 1, "behind1": 2, "unknown": 3}
    behind.sort(key=lambda r: (order.get(r["status"], 9), (r.get("name") or "").lower()))
    cur = releases[0] if releases else None
    nxt = next_patch_tuesday(cur["month"]) if cur else None
    stale = bool(nxt and now.date() > nxt + timedelta(days=STALE_GRACE_DAYS))
    return {
        "windows": len(win),
        "counts": counts,
        "upToDate": counts["current"] + counts["hotpatch"],
        "baseline": cur and {k: cur[k] for k in ("month", "lcu", "lcuKb", "hotpatch", "hotpatchKb")},
        "nextPatchTuesday": nxt.isoformat() if nxt else None,
        "stale": stale,
        "behindDevices": behind[:BEHIND_ROWS],
        "behindTruncated": max(0, len(behind) - BEHIND_ROWS),
    }
