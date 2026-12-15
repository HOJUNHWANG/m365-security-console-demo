from datetime import datetime, timedelta, timezone

from ..config import settings
from ..graph_client import graph_get

DORMANT_DAYS = 90
GUEST_LIST_MAX = 200


def parse_keep(raw: str | None) -> tuple[dict[str, str], list[str]]:
    keep: dict[str, str] = {}
    errors: list[str] = []
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        addr, _, note = part.partition("=")
        addr = addr.strip().lower()
        if addr.count("@") != 1 or addr.startswith("@") or addr.endswith("@") or " " in addr:
            errors.append(part)
            continue
        keep[addr] = note.strip()
    return keep, errors


def _external_address(u: dict) -> str:
    mail = (u.get("mail") or "").strip().lower()
    if mail:
        return mail
    upn = (u.get("userPrincipalName") or "").lower()
    if "#ext#" not in upn:
        return upn
    local = upn.split("#ext#")[0]
    head, sep, tail = local.rpartition("_")
    return f"{head}@{tail}" if sep else local


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


async def _all_users() -> list:
    params = {
        "$select": "id,displayName,userPrincipalName,mail,userType,accountEnabled,"
                   "externalUserState,externalUserStateChangeDateTime,createdDateTime,"
                   "signInActivity",
        "$top": 999,
    }
    out = []
    data = await graph_get("/users", params=params)
    while True:
        out.extend(data.get("value", []))
        nxt = data.get("@odata.nextLink")
        if not nxt:
            break
        data = await graph_get(nxt)
    return out


def _last_activity(u: dict) -> str | None:
    sa = u.get("signInActivity") or {}
    stamps = [sa.get("lastSignInDateTime"),
              sa.get("lastNonInteractiveSignInDateTime"),
              sa.get("lastSuccessfulSignInDateTime")]
    stamps = [s for s in stamps if s]
    return max(stamps) if stamps else None


async def fetch() -> dict:
    return summarize(await _all_users())


def summarize(users: list, now: datetime | None = None, keep_raw: str | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    keep, keep_errors = parse_keep(settings.guest_keep if keep_raw is None else keep_raw)
    dormant_before = _iso(now - timedelta(days=DORMANT_DAYS))

    total = len(users)
    enabled = sum(1 for u in users if u.get("accountEnabled"))
    guests_raw = [u for u in users if u.get("userType") == "Guest"]

    guests = []
    for u in guests_raw:
        state = u.get("externalUserState") or "Unknown"
        pending = state == "PendingAcceptance"
        last = _last_activity(u)
        dormant = (not pending) and (last is None or last < dormant_before)
        days_idle = None
        if last:
            try:
                days_idle = (now - datetime.fromisoformat(last.replace("Z", "+00:00"))).days
            except ValueError:
                days_idle = None
        address = _external_address(u)
        kept = address in keep
        guests.append({
            "name": u.get("displayName") or "",
            "upn": u.get("userPrincipalName") or "",
            "mail": u.get("mail") or "",
            "address": address,
            "kept": kept,
            "keptNote": keep.get(address, "") if kept else "",
            "state": state,
            "enabled": bool(u.get("accountEnabled")),
            "invited": u.get("createdDateTime"),
            "lastActivity": last,
            "daysIdle": days_idle,
            "neverSignedIn": last is None,
            "dormant": dormant,
            "pending": pending,
        })

    guests.sort(key=lambda g: (g["kept"] or (not g["pending"] and not g["dormant"]),
                               g["kept"],
                               not g["neverSignedIn"],
                               -(g["daysIdle"] or 0)))

    review = [g for g in guests if not g["kept"]]
    guests_pending = sum(1 for g in review if g["pending"])
    guests_dormant = sum(1 for g in review if g["dormant"])
    guests_never = sum(1 for g in review if g["neverSignedIn"] and not g["pending"])
    guests_kept = len(guests) - len(review)
    present = {g["address"] for g in guests}

    return {
        "available": True,
        "total": total,
        "enabled": enabled,
        "disabled": total - enabled,
        "guests": len(guests),
        "guestsPending": guests_pending,
        "guestsDormant": guests_dormant,
        "guestsNeverSignedIn": guests_never,
        "guestsActive": len(guests) - guests_pending - guests_dormant - guests_kept,
        "guestsKept": guests_kept,
        "guestKeepUnmatched": sorted(a for a in keep if a not in present),
        "guestKeepErrors": keep_errors,
        "guestsDisabled": sum(1 for g in guests if not g["enabled"]),
        "members": total - len(guests),
        "dormantDays": DORMANT_DAYS,
        "guestList": guests[:GUEST_LIST_MAX],
        "guestListTruncated": len(guests) > GUEST_LIST_MAX,
    }
