from fastapi import FastAPI

from app.routers.productos import router

app = FastAPI(title="productos-service")
app.include_router(router)


@app.get("/health")
def health():
    return {"estado": "ok"}
