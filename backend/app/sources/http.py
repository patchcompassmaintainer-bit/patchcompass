import time

import httpx

from .. import __version__

USER_AGENT = f"patchcompass/{__version__}"


def client() -> httpx.Client:
    return httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": USER_AGENT})


def get(http: httpx.Client, url: str, **kwargs) -> httpx.Response:
    return send(http, "GET", url, **kwargs)


def send(http: httpx.Client, method: str, url: str, **kwargs) -> httpx.Response:
    """Waits and retries transient failures; raises if they persist (failures are shown in the UI)."""
    for attempt in range(4):
        try:
            res = http.request(method, url, **kwargs)
            if res.status_code not in (403, 429, 500, 502, 503, 504):
                return res.raise_for_status()
            error: Exception = httpx.HTTPStatusError(
                f"HTTP {res.status_code}: {url}", request=res.request, response=res)
        except httpx.TransportError as e:
            error = e
        if attempt < 3:
            time.sleep(6 * 2**attempt)
    raise error
