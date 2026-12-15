from fastapi import FastAPI

from app.routers import reportes_pickle
from app.routers.pedidos import router

app = FastAPI(title="pedidos-service")
app.include_router(router)
app.include_router(reportes_pickle.router)


@app.get("/health")
def health():
    return {"estado": "ok"}
