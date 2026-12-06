"""
api_routes.py
-------------
Top-level API handler importing both auth.py and order_processor.py.
Shows up as a Blast-Radius Caller when auditing downstream modules.
"""

from auth import login
from order_processor import process_checkout


def checkout_endpoint(request_payload: dict) -> dict:
    """Simulates a REST endpoint handling authenticated checkout."""
    username = request_payload.get("username", "")
    token = request_payload.get("token", "")

    if not login(username, token):
        return {"status": 401, "message": "Unauthorized"}

    return process_checkout(
        username=username,
        base_amount=request_payload.get("amount", 100.0),
        fee_formula=request_payload.get("fee_formula", "5.0"),
        card_last4=request_payload.get("card_last4", "4242"),
    )