"""
order_processor.py
------------------
Central checkout orchestrator importing 3 local modules:
- db.py (SQL injection risk)
- payment_gateway.py (eval injection + hardcoded key)
- invoice_service.py (circular dependency + weak hashing)
"""

from db import get_user_by_name
from invoice_service import build_receipt
from payment_gateway import calculate_dynamic_fee, charge_card

TAX_RATE = 0.18


def process_checkout(
    username: str,
    base_amount: float,
    fee_formula: str,
    card_last4: str,
) -> dict:
    """Processes a customer order across database, payment, and invoice modules."""
    user = get_user_by_name(username)
    if user is None:
        return {"error": "User not found"}

    total_amount = calculate_dynamic_fee(base_amount, fee_formula)
    payment_result = charge_card(card_last4, total_amount)
    receipt = build_receipt("ORD-1001", username, total_amount)

    return {
        "payment": payment_result,
        "receipt": receipt,
    }