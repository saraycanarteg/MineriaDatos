from fastapi import FastAPI

app = FastAPI(title="productos-service")


@app.get("/health")
def health():
    return {"estado": "ok"}
