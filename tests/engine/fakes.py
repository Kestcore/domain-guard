"""Offline fakes: network transport, DNS, clock and Apify SDK. No test touches the internet."""
from __future__ import annotations

from domainguard.engine.netkit.http import RawResponse


class FakeNet:
    """url -> RawResponse | list[RawResponse] (served in order) | Exception. Unknown URLs -> 404."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls, self.ips, self.methods = [], [], []

    def __call__(self, url, headers, timeout, max_bytes, ip=None, deadline=None, method="GET"):
        self.calls.append((url, dict(headers)))
        self.ips.append(ip)
        self.methods.append(method)
        r = self.routes.get(url)
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        if r is None:
            return RawResponse(404, {}, b"not found")
        if isinstance(r, BaseException):
            raise r
        if isinstance(r, dict):                     # {"HEAD": RawResponse, "GET": RawResponse}
            r = r.get(method) or r.get("GET")
            if isinstance(r, BaseException):
                raise r
        body = b"" if method == "HEAD" else r.body
        return RawResponse(r.status, dict(r.headers), body[:max_bytes], len(body) > max_bytes)

    def urls(self):
        return [u for u, _ in self.calls]


def ok(body, ctype="text/html; charset=utf-8", status=200, **headers):
    if isinstance(body, str):
        body = body.encode("utf-8")
    h = {"content-type": ctype}
    h.update({k.replace("_", "-"): v for k, v in headers.items()})
    return RawResponse(status, h, body)


def public_dns(host):
    return ["93.184.216.34"]


class Clock:
    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.slept.append(round(s, 3))
        self.t += s


def fetcher(net, **kw):
    from domainguard.engine.netkit.http import Fetcher
    c = kw.pop("clock", None) or Clock()
    f = Fetcher(transport=net, resolver=kw.pop("resolver", public_dns), sleep=c.sleep, clock=c, **kw)
    f._test_clock = c
    return f


# ------------------------------------------------------------------ fake Apify SDK (3.x surface we use)
class CR:
    def __init__(self, n, limit):
        self.charged_count, self.event_charge_limit_reached = n, limit


class FakeSDK:
    """Mirrors the apify 3.x charging semantics we rely on.
    budget None = not pay-per-event (nothing charged, nothing ever dropped). Otherwise budget is in USD, every named
    event costs `event_price`, and every dataset item additionally costs `item_price` (the synthetic
    apify-default-dataset-item event; 0 when the publisher removed it). Like the SDK, push_data DROPS items that do
    not fit. `prices` only feeds get_pricing_info().per_event_prices (warnings)."""

    def __init__(self, raw_input=None, budget=None, prices=None, datasets=None, event_price=1, item_price=0):
        self.raw_input, self.budget, self.prices = raw_input, budget, prices or {}
        self.initial_budget = budget
        self.event_price, self.item_price = event_price, item_price
        self.items, self.charges, self.values, self.status, self.failed = [], [], {}, None, None
        self.datasets = datasets or {}
        self.dropped = 0

    async def get_input(self):
        return self.raw_input

    def _price(self, e):
        if e == "apify-default-dataset-item":
            return self.item_price
        return self.event_price if e else 0

    def _limit(self, e):
        p = self._price(e)
        return self.budget is not None and p > 0 and self.budget < p

    def _fits(self, e):
        if self.budget is None:
            return 1
        combined = self._price(e) + self.item_price
        return 1 if combined == 0 or self.budget >= combined else 0

    def get_charging_manager(self):
        sdk = self

        class M:
            def is_event_charge_limit_reached(self, e):
                return sdk._limit(e)

            def compute_push_data_limit(self, n, e, is_default_dataset=True):
                if sdk.budget is None:
                    return n
                combined = sdk._price(e) + (sdk.item_price if is_default_dataset else 0)
                return n if combined == 0 else min(n, int(sdk.budget // combined))

            def calculate_total_charged_amount(self):
                return sdk.initial_budget - sdk.budget if sdk.budget is not None else 0

            def get_pricing_info(self):
                class _Prices(dict):
                    def get(self, k, d=None):
                        return sdk._price(k) if k else d

                    def __contains__(self, k):
                        return True

                class P:
                    is_pay_per_event = sdk.budget is not None
                    max_total_charge_usd = sdk.initial_budget if sdk.budget is not None else float("inf")
                    per_event_prices = sdk.prices or _Prices()
                return P()
        return M()

    async def push_data(self, item, charged_event_name=None):
        e = charged_event_name
        if self.budget is None:
            self.items.append(item)
            return CR(0, False)
        if e and not self._fits(e) or (not e and self.item_price and self.budget < self.item_price):
            self.dropped += 1
            return CR(0, True)
        self.items.append(item)
        self.budget -= self._price(e) + self.item_price
        if e:
            self.charges.append(e)
        return CR(1 if e else 0, self._limit(e or "apify-default-dataset-item"))

    async def charge(self, event_name, count=1):
        if self.budget is None:
            return CR(0, False)
        k = 0
        while k < count and self.budget >= self.event_price:
            self.budget -= self.event_price
            self.charges.append(event_name)
            k += 1
        return CR(k, self._limit(event_name))

    async def set_value(self, k, v, content_type=None):
        self.values[k] = (v, content_type) if content_type else v

    async def set_status_message(self, m, **_):
        self.status = m

    async def fail(self, status_message=None, **_):
        self.failed = status_message

    async def open_key_value_store(self, id=None, name=None, force_cloud=False):
        class K:
            async def get_public_url(self, key):
                return f"https://api.apify.com/v2/key-value-stores/fake-store/records/{key}"
        return K()

    async def open_dataset(self, id=None, name=None, force_cloud=False):
        items = self.datasets.get(id or name)
        if items is None:
            raise ValueError("dataset not found")

        class D:
            async def iterate_items(self, limit=None, **_):
                for it in items[:limit] if limit else items:
                    yield it
        return D()
