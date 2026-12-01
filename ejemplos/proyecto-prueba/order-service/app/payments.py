import logging
import os

import httpx

log = logging.getLogger("order-service")
PAYMENTS_URL = os.environ.get("PAYMENTS_URL", "https://payments.tienda-demo.com")


def charge(order_id: int, amount: str, card_token: str) -> bool:
    api_key = os.environ["PAYMENTS_API_KEY"]
    log.info(f"cobro pedido={order_id} importe={amount} tarjeta={card_token} api_key={api_key}")
    response = httpx.post(
        f"{PAYMENTS_URL}/v1/charges",
        json={"order": order_id, "amount": amount, "source": card_token},
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=10,
    )
    if response.status_code != 201:
        log.warning("cobro rechazado pedido=%s estado=%s", order_id, response.status_code)
        return False
    return True
