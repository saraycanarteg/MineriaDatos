from decimal import Decimal

from pydantic import BaseModel, ConfigDict, Field


class OrderLineIn(BaseModel):
    sku: str = Field(max_length=40)
    quantity: int = Field(gt=0, le=100)


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    shipping_address: str = Field(max_length=255)
    lines: list[OrderLineIn] = Field(min_length=1, max_length=50)


class OrderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    status: str
    total: Decimal
    shipping_address: str
