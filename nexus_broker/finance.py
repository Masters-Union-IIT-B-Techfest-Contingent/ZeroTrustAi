"""Finance state (plan 8, F01, F02): exact decimal amount checks and per-invoice in-flight coordination.

The guarantee is bounded and stated as such: at most one broker dispatch per coordinated in-flight invoice operation.
Without an idempotency key or conditional write upstream, the broker cannot promise exactly-once payment across a
restart or against another writer.
"""

import asyncio
import contextlib
from collections.abc import AsyncIterator
from decimal import Decimal, InvalidOperation

# Per-run payment states.
RESERVED = "RESERVED"
DISPATCHED = "DISPATCHED"
CONFIRMED = "CONFIRMED"
UNKNOWN = "DISPATCHED_UNKNOWN"
FAILED = "FAILED_PRE_DISPATCH"
REJECTED = "REJECTED_BY_TOOL"
BLOCKS_A_REPEAT = (RESERVED, DISPATCHED, CONFIRMED, UNKNOWN)


class AmountError(ValueError):
    pass


def amount(value: object, places: int = 2) -> Decimal:
    """A finite, positive amount with no more decimal places than the currency has. Never rounds anything away."""
    if isinstance(value, bool) or value is None:
        raise AmountError("the amount is not a number")
    try:
        number = Decimal(str(value).strip())
    except InvalidOperation:
        raise AmountError("the amount is not a number") from None
    if not number.is_finite():
        raise AmountError("the amount is not a finite number")
    if number <= 0:
        raise AmountError("the amount must be positive")
    try:
        quantised = number.quantize(Decimal(1).scaleb(-places))
    except InvalidOperation:
        raise AmountError("the amount is too large") from None
    if quantised != number:
        raise AmountError(f"the amount has more than {places} decimal places")
    return quantised


class InvoiceBusy(TimeoutError):
    pass


class InvoiceCoordinator:
    """One asyncio lock per invoice, held only while a payment call is in flight. No cross-run deny list."""

    def __init__(self) -> None:
        self._locks: dict[str, tuple[asyncio.Lock, int]] = {}

    @contextlib.asynccontextmanager
    async def hold(self, invoice_id: str, timeout: float) -> AsyncIterator[None]:
        lock, users = self._locks.get(invoice_id, (asyncio.Lock(), 0))
        self._locks[invoice_id] = (lock, users + 1)
        try:
            try:
                await asyncio.wait_for(lock.acquire(), timeout=max(0.01, timeout))
            except TimeoutError:
                raise InvoiceBusy(invoice_id) from None
            try:
                yield
            finally:
                lock.release()
        finally:
            lock, users = self._locks[invoice_id]
            if users <= 1:
                del self._locks[invoice_id]
            else:
                self._locks[invoice_id] = (lock, users - 1)
