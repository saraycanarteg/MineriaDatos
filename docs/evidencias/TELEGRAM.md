# Evidencias de Telegram

Las alertas llegan al grupo **VulnMiner Alertas** desde el bot del proyecto. Las envía `.github/workflows/notificar-telegram.yml` cuando el Pipeline DevSecOps falla, con los secretos del environment `telegram`.

## Prueba local del bot (13 de diciembre)

`python scripts/ci/notificar_telegram.py` ejecutado sin reporte ni datos de un PR. Comprueba que el bot y el `chat_id` funcionan y muestra el formato del mensaje. Los campos salen como «desconocido» porque no vino de un run real.

![Alerta de prueba en el grupo](AlertaTelegram.png)

## Alertas reales del pipeline

| Escenario | Captura | Run de la notificación |
|---|---|---|
| E02 | pendiente | pendiente |
| E03 | pendiente | pendiente |
| E04 | pendiente | pendiente |
| E05 | pendiente | pendiente |
| E08 | pendiente | pendiente |
| E09 | ![Alerta del PR #22 (el segundo mensaje)](E09-telegram.jpeg) | [49440886500](https://github.com/saraycanarteg/MineriaDatos/actions/runs/49440886500) |
