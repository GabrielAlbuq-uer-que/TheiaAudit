from contextlib import asynccontextmanager
import mimetypes
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from backend import db
from backend.routers import (
    ai,
    audits,
    clients,
    criteria,
    cves,
    exports,
    findings,
    firmware,
    inventory,
    policies,
    topology,
)
from backend.services.export_service import get_export_capabilities
from engine.vendor_parsers import list_supported_vendors

# Registro explícito de MIME types para servir ES Modules, CSS, SVG e ICO sem falhas no navegador
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")
mimetypes.add_type("image/x-icon", ".ico")

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(
    title="Theia Audit Multi-Vendor Firewall Audit API",
    version="3.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def disable_static_cache(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


# Routers modulares
app.include_router(clients.router)
app.include_router(audits.router)
app.include_router(policies.router)
app.include_router(criteria.router)
app.include_router(findings.router)
app.include_router(inventory.router)
app.include_router(firmware.router)
app.include_router(topology.router)
app.include_router(exports.router)
app.include_router(cves.router)
app.include_router(ai.router)


@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_path = WEB_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail=f"index.html não encontrado em {WEB_DIR}.")
    return FileResponse(str(index_path))


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon():
    ico_path = WEB_DIR / "favicon.ico"
    if ico_path.exists():
        return FileResponse(str(ico_path), media_type="image/x-icon")
    svg_path = WEB_DIR / "favicon.svg"
    if svg_path.exists():
        return FileResponse(str(svg_path), media_type="image/svg+xml")
    raise HTTPException(status_code=404, detail="favicon não encontrado.")


@app.get("/.well-known/appspecific/com.chrome.devtools.json", include_in_schema=False)
def chrome_devtools_probe():
    return Response(status_code=204)


@app.get("/api/vendors")
def get_supported_vendors():
    return {"vendors": list_supported_vendors()}


@app.get("/api/health")
def health_check():
    caps = get_export_capabilities()
    return {
        "status": "ok",
        "version": "3.1.0",
        "web_dir": str(WEB_DIR),
        "db_path": str(db.DB_PATH),
        "db_exists": db.DB_PATH.exists(),
        "files": {
            "index.html": (WEB_DIR / "index.html").exists(),
            "css/main.css": (WEB_DIR / "css" / "main.css").exists(),
            "js/main.js": (WEB_DIR / "js" / "main.js").exists(),
        },
        "capabilities": {
            "weasyprint": caps["weasyprint"],
            "python_pptx": caps["pptx"],
            "pptx": caps["pptx"],
        },
    }


WEB_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")
