from fastapi import FastAPI

from app.routers.auth import router

app = FastAPI(title="auth-service")
app.include_router(router)


@app.get("/health")
def health():
    return {"estado": "ok"}
