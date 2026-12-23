from fastapi import APIRouter, HTTPException

from backend import db
from backend.schemas.overrides import CveTriagePatch, FirmwareVersionPatch
from backend.services.audit_service import get_resolved_audit_payload
from engine.fortigate_engine import _normalize_semver

router = APIRouter(prefix="/api/audits/{audit_id}/firmware", tags=["firmware"])


@router.patch("/version")
def patch_firmware_version(audit_id: int, req: FirmwareVersionPatch):
    if not db.get_audit(audit_id):
        raise HTTPException(status_code=404, detail="Auditoria não encontrada.")
    clean = _normalize_semver(req.firmware_semver)
    if not clean:
        raise HTTPException(
            status_code=400,
            detail="Versão inválida. Informe no formato X.Y.Z (ex.: 7.4.12).",
        )
    db.upsert_override(audit_id, "firmware", "version", {"firmware_semver": clean}, merge=False)
    return get_resolved_audit_payload(audit_id)


@router.patch("/cves/{cve_id}")
def patch_cve_triage(audit_id: int, cve_id: str, req: CveTriagePatch):
    if not db.get_audit(audit_id):
        raise HTTPException(status_code=404, detail="Auditoria não encontrada.")
    patch = req.model_dump(exclude_none=True)
    db.upsert_override(audit_id, "cve", cve_id.strip().upper(), patch, merge=True)
    return get_resolved_audit_payload(audit_id)
