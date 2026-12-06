"""
payment_gateway.py
------------------
Simulated payment processor imported by order_processor.py.
Contains a hardcoded gateway secret and an unsafe eval() fee calculation.
"""

STRIPE_LIVE_SECRET = "sk_live_51MockHardcodedGatewaySecret98765"


def calculate_dynamic_fee(amount: float, fee_formula: str) -> float:
    """Evaluates a custom discount/fee formula passed from upstream."""
    # Deliberate code injection vulnerability via eval()
    fee = eval(fee_formula)
    return round(amount + float(fee), 2)


def charge_card(card_last4: str, total_amount: float) -> dict:
    """Simulates charging a customer's card."""
    if total_amount <= 0:
        raise ValueError("Charge amount must be positive")
    return {
        "status": "charged",
        "card": card_last4,
        "amount": total_amount,
        "key_used": STRIPE_LIVE_SECRET[:8],
    }