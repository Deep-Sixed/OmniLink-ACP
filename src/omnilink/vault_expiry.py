"""OmniLink Vault: when the stored AppRole logins expire, and warnings before they do.

A login is the ``role_id`` and ``secret_id`` with which the gateway, or OmniLink for a
principal, signs in to the backend. The ``secret_id`` expires (32 days as
``vault_admin.py`` sets it up), and then every sign-in is refused. This module asks the
backend when, for the gateway's login and for each principal's, and warns with 14, 7, 3
and 1 day left. It never issues, replaces or revokes a login.

- **As the login itself.** Each check signs in with the login and looks up that same
  login, the one right ``vault_admin.py`` gives each role over its own logins. Without it
  (a backend set up earlier) the expiry is unknown, and nothing else changes.
- **Apart from everything else.** A check has its own connection and token. It never uses
  or drops the token real calls use, and its failure never makes them back off.
- **By the backend's clock.** The time left is the backend's ``expiration_time`` less the
  backend's own time, read from the answers to that sign-in and lookup (their ``Date``).
  OmniLink's wall clock takes no part, so setting it forward or back changes nothing.
  Between checks, and while the backend does not answer, the last reading is run on by
  OmniLink's steady clock, for a day at most. With no time that can be trusted, the time
  left is unknown and no warning is made up. A backend whose own clock is wrong is
  believed: it is the clock that ends the login.
- **Once per warning.** Each step is logged and audited once for one login and expiry. The
  audit log is the memory, so a restart does not repeat it. Until the
  audit log has a record it is kept in a file beside the database, which a restart reads.
  (A warning can repeat only if that file cannot be written either.)
- **Nothing sensitive.** No ``secret_id``, ``role_id``, accessor, token or backend error
  body is kept, logged, audited or returned: only whose login it is, a state and a time.
"""
from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import hashlib
import json
import logging
import os
import re
import stat
import time
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

from . import vault
from .vault import _SEGMENT, VaultConfig, VaultError, _secret_file

_log = logging.getLogger("omnilink.vault")

DAY = 86400
#: Days left at which to warn, each once.
STEPS = (14, 7, 3, 1)
INTERVAL = 3600.0               # between checks
RETRY = 300.0                   # sooner, after the backend was sealed or unreachable
#: ``ok`` (the expiry is known), ``no_expiry``, or why this check did not learn it.
STATES = ("ok", "no_expiry", "pending", "no_permission", "refused", "sealed", "unavailable", "unreadable",
          "suspended", "no_time")
KIND = "vault.login_expiring"
#: How long the last reading of the backend's time is run on by OmniLink's steady clock.
FRESH = float(DAY)
#: The backend gives its time to the second, so it may read a little before the time at
#: which it made the login.
EARLY = 5.0
#: A backend may still accept a login a little after its expiry (HashiCorp Vault 2.2.2 was
#: seen to, for most of a minute). A time further past it is not the clock that ends the login.
LATE = 300.0


@dataclasses.dataclass(frozen=True)
class Login:
    """A stored login: whose it is, and the client configuration that signs in with it."""
    principal: str | None       # None: the gateway's own
    kind: str                   # gateway, agents or services
    config: VaultConfig
    suspended: bool = False

    @property
    def who(self) -> str:
        return "the gateway" if self.principal is None else f"principal {self.principal!r}"


@dataclasses.dataclass(frozen=True)
class Found:
    state: str
    expires: float | None = None        # epoch seconds, from the last check that learned it
    checked: float | None = None        # when it was learned
    file: tuple | None = None           # which file it was learned for, so a replaced one is not mistaken for it
    at: float | None = None             # the backend's time at the last check that could trust it
    steady: float | None = None         # and OmniLink's steady clock at that moment


@dataclasses.dataclass(frozen=True)
class Seen:
    """What one check learned: the expiry, and the backend's time or why it is not trusted."""
    expires: float | None
    at: float | None = None
    steady: float | None = None
    why: str | None = None


class _Failed(Exception):
    def __init__(self, state: str):
        super().__init__(state)
        self.state = state


class _NoTime(Exception):
    """The backend's time cannot be trusted. ``why`` is one word, and nothing of the answer."""
    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


def _steady() -> float:
    """Seconds on a clock that nothing sets: it only runs, also while the machine sleeps
    where the system can tell."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


_HTTP_DATE = re.compile(r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
                        r" ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT")
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _http_date(text: str) -> float:
    """An HTTP ``Date`` in the one form a server may send (RFC 9110, 5.6.7), exactly: a
    real time, in GMT, with the weekday that day has. Anything else is not guessed at."""
    found = _HTTP_DATE.fullmatch(text)
    if found is None:
        raise _NoTime("malformed")
    weekday, day, month, year, hour, minute, second = found.groups()
    try:
        when = datetime(int(year), _MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second),
                        tzinfo=timezone.utc)
    except ValueError:
        raise _NoTime("malformed") from None
    if _DAYS[when.weekday()] != weekday:
        raise _NoTime("malformed")
    return when.timestamp()


def _answered_at(response: httpx.Response) -> float:
    """The backend's time on one answer. Only from the backend itself: an answer that came
    through a proxy or from a cache carries a time that may be another machine's, or old."""
    if "via" in response.headers or "age" in response.headers:
        raise _NoTime("intermediary")
    dates = response.headers.get_list("date")
    if not dates:
        raise _NoTime("missing")
    if len(dates) > 1:
        raise _NoTime("repeated")
    return _http_date(dates[0])


def _backend_time(first: httpx.Response, second: httpx.Response, elapsed: float, data: dict,
                  expires: float) -> float:
    """The backend's time as of the lookup, if the sign-in and the lookup agree on it and
    it can be the clock that made this login and will end it. Raises _NoTime."""
    began, at = _answered_at(first), _answered_at(second)
    # Two readings of one clock, each to the second, no further apart than the time they took.
    if not 0 <= at - began <= elapsed + 1:
        raise _NoTime("inconsistent")
    try:
        created = _epoch(data.get("creation_time"))
    except _Failed:
        created = None
    if created is None or at < created - EARLY or at > expires + LATE:
        raise _NoTime("incompatible")
    return at


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: object) -> float | None:
    """An RFC 3339 time from the backend; None for its zero time (no expiry)."""
    if not isinstance(value, str):
        raise _Failed("unavailable")
    if value.startswith("0001-"):
        return None
    try:
        when = datetime.fromisoformat(re.sub(r"\.\d+", "", value).replace("Z", "+00:00"))
    except ValueError:
        raise _Failed("unavailable") from None
    if when.tzinfo is None:
        raise _Failed("unavailable")
    return when.timestamp()


async def look_up(config: VaultConfig) -> Seen:
    """When this login expires (None: it does not), and the backend's time as it said so.
    One sign-in and one lookup, on a connection of their own, within one deadline: the time
    is read from those two answers, and no other call is made. Raises _Failed with a state."""
    try:
        role_id = _secret_file(config.role_id_file)
        secret_id = _secret_file(config.secret_id_file)
        client = vault.VaultClient(config)
    except OSError:                         # the login's files, or the pinned CA
        raise _Failed("unreadable") from None

    async def run() -> Seen:
        began = _steady()
        first = response = await client._request("POST", f"/v1/auth/{config.approle_mount}/login",
                                         body={"role_id": role_id, "secret_id": secret_id})
        if response.status_code == 503:
            raise _Failed("sealed")
        if response.status_code in (400, 401, 403):
            raise _Failed("refused")        # expired, revoked, or the role is gone
        if response.status_code != 200:
            raise _Failed("unavailable")
        try:
            auth = response.json()["auth"]
            token, role = auth["client_token"], auth["metadata"]["role_name"]
        except (ValueError, KeyError, TypeError):
            raise _Failed("unavailable") from None
        if not isinstance(token, str) or not isinstance(role, str) or not _SEGMENT.fullmatch(role) \
                or role in (".", ".."):
            raise _Failed("unavailable")
        response = await client._request("POST", f"/v1/auth/{config.approle_mount}/role/{role}/secret-id/lookup",
                                         token=token, body={"secret_id": secret_id})
        if response.status_code == 403:
            raise _Failed("no_permission")
        if response.status_code == 503:
            raise _Failed("sealed")
        if response.status_code != 200:
            raise _Failed("unavailable")
        ended = _steady()
        try:
            data = response.json()["data"]
            expires = _epoch(data["expiration_time"])
        except (ValueError, KeyError, TypeError):
            raise _Failed("unavailable") from None
        if expires is None:
            return Seen(None)
        try:
            return Seen(expires, _backend_time(first, response, ended - began, data, expires), ended)
        except _NoTime as exc:
            return Seen(expires, why=exc.why)

    try:
        return await asyncio.wait_for(run(), config.timeout_seconds)
    except (TimeoutError, VaultError):
        raise _Failed("unavailable") from None
    finally:
        await client.aclose()


def step(days_left: float) -> int | None:
    """The warning step reached: the smallest of STEPS not below the days left, 0 once
    expired, or None while no warning is due."""
    if days_left <= 0:
        return 0
    return min((s for s in STEPS if days_left <= s), default=None)


class Logins:
    """What is known of every stored login's expiry, for one runtime."""

    def __init__(self, runtime: Any, *, wall: Callable[[], float] | None = None):
        self.runtime = runtime
        #: For tests only: a clock that stands in for the backend's. The gateway sets none.
        self._wall = wall
        self._found: dict[str | None, Found] = {}
        #: What the audit log is known to hold, and what it still lacks.
        self._recorded: dict[str | None, tuple[str, int]] = {}
        self._owed = _Owed(runtime.store.path)
        self._troubles: set[str] = set()

    def stored(self) -> list[Login]:
        """The gateway's login, then each principal's. A suspended principal's is listed
        and not used: suspended means OmniLink does not sign in as it."""
        config = vault.current()
        if config is None:
            return []
        config = dataclasses.replace(config, management=None)
        switch = self.runtime.store.query_one("SELECT suspended FROM vault_switch WHERE id = 1")
        stopped = switch is None or bool(switch["suspended"])
        found = [Login(None, "gateway", config)]
        for row in self.runtime.store.query(
                "SELECT v.*, p.enabled FROM vault_identities v JOIN principals p ON p.id = v.principal_id"
                " ORDER BY v.principal_id"):
            found.append(Login(row["principal_id"], row["mount"].removeprefix("approle-"), dataclasses.replace(
                config, approle_mount=row["mount"], role_id_file=row["role_id_file"],
                secret_id_file=row["secret_id_file"]),
                suspended=stopped or bool(row["suspended"]) or not row["enabled"]))
        return found

    # -- checking ------------------------------------------------------------------------------------------------

    async def check(self) -> bool:
        """Check every login once, one at a time, and warn where a step is reached.
        Whether nothing is left to try again soon: the backend answered for all of them
        with a time that can be trusted, and every warning is recorded."""
        answered = recorded = timed = True
        logins = await asyncio.to_thread(self.stored)
        found: dict[str | None, Found] = {}
        for login in logins:
            before, file = self._found.get(login.principal), _file(login.config.secret_id_file)
            if before is None or before.file != file:
                before = Found("pending")
            if login.suspended:
                now = dataclasses.replace(before, state="suspended", file=file)
            else:
                try:
                    seen = await look_up(login.config)
                    if seen.at is not None:
                        at, steady = seen.at, seen.steady
                    else:                                   # the last reading for the same login, while it is fresh
                        at, steady = before.at, before.steady
                    if self._wall is not None:
                        checked = self._wall()
                    else:
                        checked = seen.at if seen.at is not None else before.checked
                    if seen.expires is None:
                        now = Found("no_expiry", None, checked, file, at, steady)
                    elif seen.at is None and self._wall is None:
                        now = Found("no_time", seen.expires, checked, file, at, steady)
                        timed = False
                        self._trouble((f"how long the vault login for {login.who} has left is unknown: the backend's"
                                       f" time could not be read ({seen.why}); tried again") if self._now(now) is None else
                                      (f"the backend's time could not be read for the login of {login.who}"
                                       f" ({seen.why}): its last reading is used, for a day at most; tried again"))
                    else:
                        now = Found("ok", seen.expires, checked, file, at, steady)
                except _Failed as exc:
                    # What was learned earlier for the same login still holds.
                    now = dataclasses.replace(before, state=exc.state, file=file)
                    answered = answered and exc.state not in ("sealed", "unavailable")
            found[login.principal] = now
            # At once, so that one slow login does not hold back what is known of the others.
            self._found[login.principal] = now
            if now.state == "no_expiry":
                # Known, not merely unanswered: what was owed was for a login since replaced.
                await asyncio.to_thread(self._owed.drop, login.principal)
            if now.expires is not None and not login.suspended:
                try:
                    recorded = await asyncio.to_thread(self._warn, login, now.expires, self._now(now)) and recorded
                except Exception as exc:                    # the memory cannot be read: the other logins go on
                    self._trouble(f"a vault login's warnings could not be read ({type(exc).__name__}); tried again")
                    recorded = False
        self._found = found
        await asyncio.to_thread(self._owed.keep, [login.principal for login in logins])
        if recorded and timed:
            self._troubles.clear()
        return answered and recorded and timed

    def _now(self, found: Found) -> float | None:
        """The time to measure this login's expiry against: the backend's, as last read for
        it and run on by the steady clock. None once that reading is a day old, or if
        there is none: OmniLink's own wall clock is never used in its place."""
        if self._wall is not None:
            return self._wall()
        if found.at is None or found.steady is None:
            return None
        age = _steady() - found.steady
        return found.at + age if 0 <= age <= FRESH else None

    def _warn(self, login: Login, expires: float, now: float | None) -> bool:
        """Say that a step is reached, once, and record it in the audit log. Whether nothing
        is left to record.

        For one login, known by its expiry, what counts is the furthest step that was said:
        in the audit log, or owed to it (kept in a file until the audit log has it, tried
        again at each check). Only a further one is said. The time decides that alone. It
        never changes what was said, so a clock set back neither repeats a warning nor
        drops or rewrites the record of one. Of several owed, the furthest is recorded: it
        covers the earlier ones. Without a time (``now`` is None) nothing new is said, and
        what is owed is still recorded, as that needs no clock."""
        who, stamp = login.principal, _iso(expires)
        reached = None if now is None else step((expires - now) / DAY)
        owed = self._owed.get(who)
        if owed is not None and owed[0] != stamp:           # for a login since replaced
            self._owed.drop(who)
            owed = None
        if owed is None and reached is None:
            return True
        recorded = self._recorded_step(who, stamp)
        if owed is not None and recorded is not None and recorded <= owed[1]:
            self._owed.drop(who)                            # written, but not yet seen to be
            owed = None
        said = min((s for s in (recorded, owed[1] if owed else None) if s is not None), default=None)
        if reached is not None and (said is None or reached < said):
            if reached == 0:
                _log.warning("the vault login of %s expired on %s; replace it", login.who, stamp)
            else:
                _log.warning("the vault login of %s expires within %d day%s, on %s; replace it before then",
                             login.who, reached, "" if reached == 1 else "s", stamp)
            owed = (stamp, reached)
        if owed is None:
            return True
        try:
            # Before the audit log is tried: it can take long to refuse, and the gateway may
            # be killed meanwhile.
            self._owed.put(who, owed)
        except Exception as exc:
            self._trouble(f"a vault login warning could not be kept in a file ({type(exc).__name__})")
        try:
            self.runtime.registry.audit.record(KIND, principal_id=who, vault_reason=f"days_{owed[1]}",
                                               vault_expires=stamp)
        except Exception as exc:                            # said already; not worth stopping for
            self._trouble(f"a vault login warning could not be audited ({type(exc).__name__}); it is tried again")
            return False
        self._recorded[who] = owed
        self._owed.drop(who)
        return True

    def _trouble(self, text: str) -> None:
        """Log a trouble of the checks themselves once, until a check goes well."""
        if text not in self._troubles:
            self._troubles.add(text)
            _log.warning("%s", text)

    def _recorded_step(self, principal: str | None, stamp: str) -> int | None:
        """The furthest step the audit log has for this login. All its warnings are read, a
        few a month: the last one may be for a login that was replaced and is back."""
        known = self._recorded.get(principal)
        if known is not None and known[0] == stamp:
            return known[1]
        steps = []
        for row in self.runtime.store.query(
                "SELECT detail FROM audit_events WHERE kind = ? AND principal_id IS ?", (KIND, principal)):
            try:
                detail = json.loads(row["detail"])
                if detail["vault_expires"] == stamp:
                    steps.append(int(detail["vault_reason"].removeprefix("days_")))
            except (KeyError, ValueError, AttributeError, TypeError):
                continue
        if not steps:
            return None
        self._recorded[principal] = (stamp, min(steps))
        return min(steps)

    async def watch(self) -> None:
        """Check now and then every hour, until cancelled. Never fails: expiry is
        advice, and must not stop the gateway."""
        while True:
            answered = False
            try:
                answered = await self.check()
            except Exception as exc:
                self._trouble(f"the vault logins could not be checked ({type(exc).__name__}); tried again")
            await asyncio.sleep(INTERVAL if answered else RETRY)

    # -- showing -------------------------------------------------------------------------------------------------

    def view(self) -> list[dict]:
        """Each login, for the Health page: whose, its state, expiry and days left. No
        network I/O: what the last check learned. The days left are by the same time the
        warnings go by, and are not given without it."""
        shown = []
        for login in self.stored():
            found = self._found.get(login.principal, Found("pending"))
            now = None if found.expires is None else self._now(found)
            left = None if now is None else (found.expires - now) / DAY
            shown.append({
                "principal": login.principal, "kind": login.kind, "state": found.state,
                "expires_at": None if found.expires is None else _iso(found.expires),
                "days_left": None if left is None else max(0, int(left)),
                "warning": None if left is None else step(left),
                "checked_at": None if found.checked is None else _iso(found.checked)})
        return shown

    def summary(self) -> dict | None:
        """For the status strip, which every role sees: the soonest expiry and how many
        logins need attention or are unknown. Not whose; the audit events, which every role can
        read too, do name the principal. None: no vault."""
        logins = self.view()
        if not logins:
            return None
        active = [e for e in logins if e["state"] != "suspended"]
        known = [e["days_left"] for e in active if e["days_left"] is not None]
        return {"soonest_days": min(known, default=None),
                "step": min((e["warning"] for e in active if e["warning"] is not None), default=None),
                "expired": sum(e["warning"] == 0 for e in active),
                "warnings": sum(e["warning"] is not None for e in active),
                "refused": sum(e["state"] == "refused" for e in active),
                "unknown": sum(e["days_left"] is None and e["state"] != "no_expiry" for e in active)}


class _Owed:
    """The warnings said that the audit log does not have yet, by login: ``(expiry, step)``. In
    a ``0600`` file of this user beside the database, not in it, because what stops the
    audit log may stop the whole database. It exists only while something is owed, and
    holds client names, times and steps, nothing of a login.

    An entry silences a warning, so a file that is not exactly as it was written, by its
    checksum and by the form of every entry, counts as empty: a damaged one may repeat a
    warning, and never hides one."""

    NAME = "vault-login-warnings.json"
    MAX = 1 << 20

    def __init__(self, database: str | os.PathLike):
        from .principal_credentials import SecretFiles
        self._files = SecretFiles(database)
        self._path = self._files.directory / self.NAME
        self._held: dict[str, tuple[str, int]] | None = None
        self._unsaved = False

    @staticmethod
    def _key(principal: str | None) -> str:
        return "gateway" if principal is None else f"principal:{principal}"

    def _all(self) -> dict[str, tuple[str, int]]:
        if self._held is None:
            self._held = self._read()
        return self._held

    def _read(self) -> dict[str, tuple[str, int]]:
        try:
            fd = os.open(self._path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd) as handle:
                st = os.fstat(handle.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > self.MAX \
                        or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                    return {}
                document = json.load(handle)
            found = document["warnings"]
            if document["sha256"] != self._checksum(found):
                return {}
        except (OSError, ValueError, RecursionError, LookupError, TypeError):
            return {}
        if not isinstance(found, dict) or not all(map(self._written, found.values())):
            return {}
        return {k: (v[0], v[1]) for k, v in found.items()}

    @staticmethod
    def _checksum(warnings: object) -> str:
        return hashlib.sha256(json.dumps(warnings, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def _written(entry: object) -> bool:
        """``[expiry, step]`` as ``put`` writes it. The step by its type too: to Python, true
        and 1.0 equal 1, and a wrong 1 hides every warning before the last day."""
        return isinstance(entry, list) and len(entry) == 2 and isinstance(entry[0], str) \
            and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", entry[0]) is not None \
            and type(entry[1]) is int and entry[1] in (0, *STEPS)

    def get(self, principal: str | None) -> tuple[str, int] | None:
        return self._all().get(self._key(principal))

    def put(self, principal: str | None, warning: tuple[str, int]) -> None:
        """Remembered in memory whatever happens; raises if the file cannot be written."""
        if self.get(principal) == warning and not self._unsaved:
            return
        self._all()[self._key(principal)] = warning
        self._save()

    def drop(self, principal: str | None) -> None:
        if self._all().pop(self._key(principal), None) is not None:
            # A leftover entry is harmless: it names a warning that was said.
            with contextlib.suppress(Exception):
                self._save()

    def keep(self, principals: list[str | None]) -> None:
        """Drop what is owed for a login that is no longer stored, and try again a change
        that could not be written."""
        keys = {self._key(p) for p in principals}
        gone = [k for k in self._all() if k not in keys]
        for key in gone:
            del self._all()[key]
        if gone or self._unsaved:
            with contextlib.suppress(Exception):
                self._save()

    def _save(self) -> None:
        self._unsaved = True
        if self._held:
            self._files._ready()
            self._files.write(self._path, json.dumps(
                {"warnings": self._held, "sha256": self._checksum(self._held)}, sort_keys=True))
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self._path)
        self._unsaved = False


def _file(path: str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return path, st.st_ino, st.st_mtime_ns


def shared(runtime: Any) -> Logins:
    """The runtime's one Logins: the watcher fills it and the dashboard reads it."""
    found = getattr(runtime, "_vault_logins", None)
    if found is None:
        found = runtime._vault_logins = Logins(runtime)
    return found
