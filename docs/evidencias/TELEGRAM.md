# Evidencias de Telegram

Las alertas llegan al grupo **VulnMiner Alertas** desde el bot del proyecto. Las envía `.github/workflows/notificar-telegram.yml` cuando el Pipeline DevSecOps falla, con los secretos del environment `telegram`.

## Prueba local del bot (13 de diciembre)

`python scripts/ci/notificar_telegram.py` ejecutado sin reporte ni datos de un PR. Comprueba que el bot y el `chat_id` funcionan y muestra el formato del mensaje. Los campos salen como «desconocido» porque no vino de un run real.

![Alerta de prueba en el grupo](AlertaTelegram.png)

## Alertas reales del pipeline

| Escenario | Captura | Run de la notificación |
|---|---|---|
| E02 | ![Alerta del PR #23 (el último mensaje)](E02-telegram.png) | [49441330991](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49441330991) |
| E03 | ![Alerta del PR #29](E03-telegram.png) | [49463283022](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49463283022) |
| E04 | ![Alerta del PR #30 (el último mensaje)](E04-telegram.png) | [49463295263](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49463295263) |
| E05 | ![Alerta del PR #26 (el último mensaje)](E05-telegram.png) | [49443300328](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49443300328) |
| E08 | ![Alerta del PR #17 (el último mensaje)](E08-telegram.png) | [49440709867](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49440709867) |
| E09 | ![Alerta del PR #22 (el segundo mensaje)](E09-telegram.jpeg) | [49440886500](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49440886500) |
