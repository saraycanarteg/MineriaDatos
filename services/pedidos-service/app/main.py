from fastapi import FastAPI

from app.routers.pedidos import router

app = FastAPI(title="pedidos-service")
app.include_router(router)


@app.get("/health")
def health():
    return {"estado": "ok"}
