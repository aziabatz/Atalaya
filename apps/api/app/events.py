from datetime import UTC, datetime
from typing import Any, Literal

EventKind = Literal["scan_finished", "sync_finished", "findings_new", "findings_fixed"]


async def emit(database, kind: EventKind, **fields: Any) -> None:
    await database["events"].insert_one({"kind": kind, "time": datetime.now(UTC), **fields})
