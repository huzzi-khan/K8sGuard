from fastapi import FastAPI, HTTPException, UploadFile, File, Header, Request
import os
import uuid
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from .scanner import analyze, parse_manifests
from .runtime_baseline import router as baseline_router
from .policy_review import router as policy_review_router
from .lab_policy_actions import router as lab_policy_actions_router
from .network_review import router as network_review_router
from .cluster_collect import collection_limitations, collect_snapshot
from .scan_coverage import manifest_coverage, scan_started_at

app = FastAPI(title="K8sGuard API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:5174", "http://127.0.0.1:5174"], allow_credentials=False,
                   allow_methods=["GET", "POST"], allow_headers=["*"])
app.include_router(baseline_router)
app.include_router(policy_review_router)
app.include_router(lab_policy_actions_router)
app.include_router(network_review_router)
scans: dict[str, dict] = {}

@app.get("/health")
def health():
    return {"status": "ok", "module": "A", "version": "0.1.0"}

@app.post("/api/scans/manifests")
async def upload_manifest(file: UploadFile = File(...)):
    scanned_at = scan_started_at()
    content = await file.read(2*1024*1024+1)
    try:
        docs = parse_manifests(content)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    scan_id = str(uuid.uuid4())
    coverage = manifest_coverage(docs, scanned_at)
    result = {"scan_id": scan_id, **analyze(docs, coverage=coverage), "coverage": coverage}
    scans[scan_id] = result
    return result

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    if scan_id not in scans: raise HTTPException(404, "Scan not found")
    return scans[scan_id]

@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: str):
    return get_scan(scan_id)["findings"]

@app.get("/api/scans/{scan_id}/graph")
def get_graph(scan_id: str):
    s = get_scan(scan_id)
    return {"nodes": s["nodes"], "edges": s["edges"]}


@app.post("/api/scans/live")
def scan_live_cluster(request: Request, x_local_scan_token: str | None = Header(default=None)):
    """Local-development-only live collection. Never expose this on a public interface."""
    expected = os.environ.get("K8SGUARD_LOCAL_SCAN_TOKEN")
    context = os.environ.get("K8SGUARD_CONTEXT")
    if not expected or not x_local_scan_token or not __import__("hmac").compare_digest(x_local_scan_token, expected):
        raise HTTPException(status_code=403, detail="Invalid local scan token")
    if not context:
        raise HTTPException(status_code=503, detail="K8SGUARD_CONTEXT is not set")
    include_operators = os.environ.get("K8SGUARD_INCLUDE_OPERATORS") == "1"
    try:
        snapshot = collect_snapshot(context=context, include_operators=include_operators)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Cluster collection unavailable: {type(exc).__name__}") from exc
    collection = {
        "source": "live_cluster", "cluster_context": context,
        "collection_errors": snapshot.errors, "collection_partial": bool(snapshot.errors),
        "coverage": snapshot.coverage(),
    }
    if not snapshot.usable:
        return JSONResponse(status_code=503, content={
            "detail": "No resources collected; check kubeconfig/API access", **collection,
        })
    if len(snapshot.resources) > 10000:
        raise HTTPException(status_code=413, detail="Too many resources for local scan")
    result = {"scan_id": str(uuid.uuid4()), **analyze(snapshot.resources, coverage=collection["coverage"]), **collection}
    result["limitations"].append(collection_limitations(include_operators))
    scans[result["scan_id"]] = result
    return result
