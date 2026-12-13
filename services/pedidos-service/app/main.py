from fastapi import FastAPI

app = FastAPI(title="pedidos-service")


@app.get("/health")
def health():
    return {"estado": "ok"}
