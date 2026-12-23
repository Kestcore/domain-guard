"""Size caps shared by all Actors. Every cap is enforced before the data is processed, never after."""
from __future__ import annotations

import math

from .errors import UtilError

MAX_FETCH_BYTES = 10 * 1024 * 1024       # one HTTP body (after decompression)
MAX_FILE_BYTES = 25 * 1024 * 1024        # one user-supplied document
MAX_TEXT_CHARS = 5_000_000               # one text passed to the chunker
MAX_ITEMS_PER_RUN = 1000                 # inputs per run
MAX_REQUESTS_PER_RUN = 2000              # HTTP requests per run, robots.txt included
MAX_REDIRECTS = 5


def approx_tokens(text: str) -> int:
    """Rough token estimate (1 token ~ 4 characters of English). Labelled 'approx' everywhere: not a real tokenizer."""
    return math.ceil(len(text) / 4) if text else 0


def cap_list(values, limit: int, what: str) -> list:
    values = list(values or [])
    if len(values) > limit:
        raise UtilError("too_many_inputs", f"At most {limit} {what} per run (got {len(values)}). Split the input.")
    return values


def check_bytes(n: int, limit: int, what: str) -> None:
    if n > limit:
        raise UtilError("too_large", f"{what} is larger than the {limit // (1024 * 1024)} MB limit.")
