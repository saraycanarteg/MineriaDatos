import os
from functools import lru_cache

from pydantic import BaseModel


class Settings(BaseModel):
    database_url: str
    jwt_public_key: str
    allowed_origins: list[str]
    reports_dir: str = "/srv/reports"


@lru_cache
def get_settings() -> Settings:
    return Settings(
        database_url=os.environ["DATABASE_URL"],
        jwt_public_key=os.environ["JWT_PUBLIC_KEY"],
        allowed_origins=os.environ.get("ALLOWED_ORIGINS", "https://tienda-demo.com").split(","),
    )
