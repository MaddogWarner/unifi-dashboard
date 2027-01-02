import asyncio
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import audit_event
from app.auth import current_active_user
from app.collectors.cve_collector import run_cve_collector_once
from app.database import get_db
from app.models.cve import CVEAlert, CVEDeviceLink, DeviceInventory
from app.models.user import User
from app.schemas.cve import CVEAlertOut, CVEListResponse, DeviceInventoryOut

router = APIRouter()


@router.get("/alerts", response_model=CVEListResponse)
async def get_cve_alerts(
    severity: str | None = None,
    acknowledged: bool | None = False,
    affected_only: bool = False,
    skip: int = 0,
    limit: int = Query(default=50, le=200),
    db: AsyncSession = Depends(get_db),
) -> CVEListResponse:
    stmt = select(CVEAlert)
    if severity:
        stmt = stmt.where(CVEAlert.severity == severity.upper())
    if acknowledged is False:
        stmt = stmt.where(CVEAlert.acknowledged_at.is_(None))
    if affected_only:
        linked_ids = select(CVEDeviceLink.cve_id)
        stmt = stmt.where(
            or_(
                CVEAlert.cve_id.in_(linked_ids),
                CVEAlert.affected_cpe.is_(None),
                CVEAlert.affected_cpe == "",
            )
        )
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar() or 0
    alerts = (
        await db.scalars(stmt.order_by(CVEAlert.cvss_score.desc().nullslast()).offset(skip).limit(limit))
    ).all()
    items = []
    for alert in alerts:
        device_names = (
            await db.scalars(
                select(DeviceInventory.name)
                .join(CVEDeviceLink, CVEDeviceLink.device_id == DeviceInventory.id)
                .where(CVEDeviceLink.cve_id == alert.cve_id)
            )
        ).all()
        items.append(
            CVEAlertOut.model_validate(
                {**alert.__dict__, "affected_devices": [name for name in device_names if name]}
            )
        )
    return CVEListResponse(total=total, items=items)


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_cve(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(current_active_user),
) -> dict[str, bool]:
    alert = await db.get(CVEAlert, alert_id)
    if not alert:
        raise HTTPException(404, "CVE alert not found")
    alert.acknowledged_at = datetime.now(UTC)
    await db.commit()
    audit_event("cve.alert_acknowledged", user=user, alert_id=alert_id, cve_id=alert.cve_id)
    return {"ok": True}


@router.get("/devices", response_model=list[DeviceInventoryOut])
async def get_devices(db: AsyncSession = Depends(get_db)) -> list[DeviceInventoryOut]:
    devices = (await db.scalars(select(DeviceInventory).order_by(DeviceInventory.name))).all()
    result = []
    for device in devices:
        cve_ids = (
            await db.scalars(select(CVEDeviceLink.cve_id).where(CVEDeviceLink.device_id == device.id))
        ).all()
        result.append(
            DeviceInventoryOut.model_validate({**device.__dict__, "active_cves": list(cve_ids)})
        )
    return result


@router.post("/refresh")
async def refresh_cve(user: User = Depends(current_active_user)) -> dict[str, str | bool]:
    asyncio.create_task(run_cve_collector_once())
    audit_event("cve.refresh_triggered", user=user)
    return {"ok": True, "message": "CVE refresh triggered"}
