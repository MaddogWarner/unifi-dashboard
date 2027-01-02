import asyncio
import json
import logging
from datetime import UTC, datetime

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import audit_event
from app.auth import current_superuser
from app.config import settings
from app.database import async_session_factory, get_db
from app.models.scan import ScanResult
from app.models.user import User
from app.schemas.scan import ScanRequest, ScanResultOut, ScanTriggerOut
from app.security import sanitise_error, validate_port_spec

router = APIRouter()
log = logging.getLogger(__name__)
_SCAN_SEMAPHORE = asyncio.Semaphore(2)


async def _run_scan(scan_id: int, request: ScanRequest) -> None:
    async with _SCAN_SEMAPHORE:
        async with async_session_factory() as session:
            scan = await session.get(ScanResult, scan_id)
            if scan is None:
                return
            scan.status = "running"
            await session.commit()
        headers = (
            {"Authorization": f"Bearer {settings.scanner_auth_token}"}
            if settings.scanner_auth_token
            else {}
        )
        try:
            async with httpx.AsyncClient(timeout=130, follow_redirects=False) as client:
                response = await client.post(
                    f"{settings.scanner_base_url}/scan",
                    json={
                        "target": request.target,
                        "ports": request.ports,
                        "scan_type": request.scan_type,
                    },
                    headers=headers,
                )
                response.raise_for_status()
                payload = response.json()
            status = "done"
            result_json = json.dumps(payload)
            output = None
        except Exception as exc:
            log.warning("Port scan %s failed: %s", scan_id, type(exc).__name__)
            safe_error = sanitise_error(exc)
            status = "error"
            result_json = json.dumps({"error": safe_error})
            output = safe_error
        async with async_session_factory() as session:
            scan = await session.get(ScanResult, scan_id)
            if scan is None:
                return
            scan.status = status
            scan.result_json = result_json
            scan.nmap_output = output
            scan.completed_at = datetime.now(UTC)
            await session.commit()


@router.post("/", response_model=ScanTriggerOut)
async def trigger_scan(
    request: ScanRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(current_superuser),
) -> ScanTriggerOut:
    try:
        validated_ports = validate_port_spec(request.ports)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    validated_request = request.model_copy(update={"ports": validated_ports})
    scan = ScanResult(
        target_ip=validated_request.target,
        scan_type=validated_request.scan_type,
        ports_requested=validated_request.ports,
        status="pending",
        triggered_by=user.email,
        created_at=datetime.now(UTC),
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    audit_event(
        "scan.triggered",
        user=user,
        scan_id=scan.id,
        target=validated_request.target,
        scan_type=validated_request.scan_type,
        ports=validated_request.ports,
    )
    asyncio.create_task(_run_scan(scan.id, validated_request))
    return ScanTriggerOut(scan_id=scan.id)


@router.get("/{scan_id}", response_model=ScanResultOut)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)) -> ScanResultOut:
    scan = await db.get(ScanResult, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan result not found")
    return scan
