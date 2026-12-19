from typing import Any
from sqlalchemy import Boolean, DateTime, Integer, String, func, Column
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base
from datetime import datetime, timezone

class ScanCache(Base):
    """Краткосрочный TTL-кэш (например, 6 часов), чтобы не долбить публичные API."""
    __tablename__ = "scan_cache"

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)


class ScanLog(Base):
    """Обезличенная телеметрия сканов без сохранения email/телефонов (GDPR-friendly)."""
    __tablename__ = "scan_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False)
    direct_contacts_found: Mapped[int] = mapped_column(Integer, default=0)
    is_parked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UnlockedReport(Base):
    __tablename__ = "unlocked_reports"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), index=True, nullable=False)
    unlock_token = Column(String(64), unique=True, index=True, nullable=False)
    paddle_txn_id = Column(String(64), unique=True, nullable=True)
    status = Column(String(20), default="pending", nullable=False)  # pending | paid
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )