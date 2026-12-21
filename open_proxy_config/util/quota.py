from __future__ import annotations

from collections import defaultdict, deque
from typing import Any


def select_balanced_proxies(proxies: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    if limit <= 0 or len(proxies) <= limit:
        return list(proxies)
    buckets: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    order: list[str] = []
    for proxy in proxies:
        typ = str(proxy.get("type") or "unknown")
        if typ not in buckets:
            order.append(typ)
        buckets[typ].append(proxy)
    selected: list[dict[str, Any]] = []
    while len(selected) < limit and any(buckets[typ] for typ in order):
        for typ in order:
            if len(selected) >= limit:
                break
            if buckets[typ]:
                selected.append(buckets[typ].popleft())
    return selected
