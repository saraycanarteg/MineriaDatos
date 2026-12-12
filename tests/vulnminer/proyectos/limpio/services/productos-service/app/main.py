from fastapi import FastAPI

from app.routers.endpoints import router

app = FastAPI(title="productos-service")
app.include_router(router)


@app.get("/health")
def health():
    return {"estado": "ok"}
