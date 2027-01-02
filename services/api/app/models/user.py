from fastapi_users.db import SQLAlchemyBaseUserTableUUID
from sqlalchemy import Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class User(SQLAlchemyBaseUserTableUUID, Base):
    theme: Mapped[str] = mapped_column(String(16), nullable=False, server_default="light")
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0", default=0)
