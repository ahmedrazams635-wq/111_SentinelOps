import uuid
from datetime import datetime

from pydantic import BaseModel


class CountItem(BaseModel):
    key: str
    count: int


class SeriesItem(BaseModel):
    time: datetime
    key: str
    count: int


class NamedCount(BaseModel):
    id: uuid.UUID
    name: str
    count: int


class TacticRef(BaseModel):
    id: str
    name: str


class TechniqueCount(BaseModel):
    technique_id: str
    technique: str
    tactics: list[TacticRef]
    count: int
