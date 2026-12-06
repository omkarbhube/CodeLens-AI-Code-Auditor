"""
invoice_service.py
------------------
Generates invoice receipts and creates a deliberate circular dependency
by importing order_processor.py back.
"""

import hashlib
from order_processor import TAX_RATE


def generate_invoice_hash(order_id: str, username: str) -> str:
    """Creates a receipt signature using weak MD5 hashing."""
    raw = f"{order_id}:{username}:{TAX_RATE}".encode("utf-8")
    # Bandit B324: Weak MD5 hash
    return hashlib.md5(raw).hexdigest()


def build_receipt(order_id: str, username: str, final_total: float) -> dict:
    """Builds the final invoice payload."""
    return {
        "order_id": order_id,
        "customer": username,
        "total_with_tax": round(final_total * (1 + TAX_RATE), 2),
        "signature": generate_invoice_hash(order_id, username),
    }