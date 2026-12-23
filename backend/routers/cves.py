import json
from fastapi import APIRouter, HTTPException, Query

from backend.schemas.workspace import SyncCvesRequest
from engine.sync_cves import (
    VENDOR_DEFAULT_BRANCHES,
    VENDOR_NVD_SPECS,
    get_advisories_path,
    sync_vendor_advisories,
)

router = APIRouter(prefix="/api/cves", tags=["cves"])


@router.get("")
def list_local_cves(vendor: str = Query(default="fortigate")):
    vid = (vendor or "fortigate").strip().lower()
    if vid not in VENDOR_NVD_SPECS:
        raise HTTPException(status_code=400, detail=f"Vendor não suportado: {vid}")
    spec = VENDOR_NVD_SPECS[vid]
    adv_path = get_advisories_path(vid)
    if not adv_path.exists():
        return {
            "vendor_id": vid,
            "os_name": spec["os_name"],
            "updated_at": "Não sincronizado",
            "source": f"Base local de {spec['os_name']} ainda não sincronizada",
            "total": 0,
            "kev_count": 0,
            "branches": VENDOR_DEFAULT_BRANCHES.get(vid, {}),
            "cves": [],
        }
    data = json.loads(adv_path.read_text(encoding="utf-8"))
    cves = data.get("cves", [])
    return {
        "vendor_id": vid,
        "os_name": data.get("os_name") or spec["os_name"],
        "updated_at": data.get("updated_at", "—"),
        "source": data.get("source", "Local"),
        "total": len(cves),
        "kev_count": sum(1 for c in cves if c.get("known_exploited")),
        "branches": data.get("branches", VENDOR_DEFAULT_BRANCHES.get(vid, {})),
        "cves": cves,
    }


@router.post("/sync")
def sync_local_cves(req: SyncCvesRequest):
    vid = (req.vendor or "fortigate").strip().lower()
    if vid not in VENDOR_NVD_SPECS:
        raise HTTPException(status_code=400, detail=f"Vendor não suportado: {vid}")
    try:
        res = sync_vendor_advisories(
            vendor_id=vid,
            days_back=req.days_back,
            nvd_api_key=req.nvd_api_key or None,
        )
        return {"sync": res, "db": list_local_cves(vendor=vid)}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao sincronizar CVEs ({vid}): {exc}")
