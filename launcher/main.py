"""
教材用の最小「カーネル起動サービス」（架空）。127.0.0.1 の演習環境専用。

利用者の要求（POST /api/kernels の env に入れた KERNEL_* の値）から、Pod のマニフェストを雛形で描画し、
模擬オーケストレータに作らせます。模擬オーケストレータへは、このサービス用のトークン（ORCH_TOKEN）で接続します。

このブランチには、教材として意図的に残した欠陥があります（README の「4つの観点」）。
"""
import json
import logging
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid

import yaml
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from jinja2 import BaseLoader, Environment, FileSystemLoader
from pydantic import BaseModel, Field

SERVICE = "jusnity-kernel-launch-lab"
SEED = "kml-v1"
ORCH_URL = os.environ.get("ORCH_URL", "http://orchestrator:8001").rstrip("/")
ORCH_TOKEN = os.environ.get("ORCH_TOKEN", "")
NAMESPACE = os.environ.get("LAUNCH_NAMESPACE", "lab-kernels")
KERNEL_IMAGE = "registry.example.invalid/lab/kernel-python:demo"
DEFAULT_WORKING_DIR = "/home/lab"
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

# 架空の利用者（デモ用の固定トークン）
USERS = {
    "tok_yamada": {"username": "yamada", "display_name": "山田 太郎（架空）"},
    "tok_sato": {"username": "sato", "display_name": "佐藤 花子（架空）"},
}

# kind ごとの模擬オーケストレータの API の場所
KIND_PATHS = {
    "Pod": ("/api/v1", "pods"),
    "ConfigMap": ("/api/v1", "configmaps"),
    "Secret": ("/api/v1", "secrets"),
    "Service": ("/api/v1", "services"),
    "PersistentVolumeClaim": ("/api/v1", "persistentvolumeclaims"),
    "RoleBinding": ("/apis/rbac.authorization.k8s.io/v1", "rolebindings"),
}

log = logging.getLogger("launcher")
app = FastAPI(title="lab kernel launcher (fictional)")
# 演習環境の保護（教材の欠陥とは無関係）：Host ヘッダーが 127.0.0.1・localhost の要求だけを受け付ける（DNS リバインディング対策）
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
manifest_env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=False)
KERNELS: dict[str, dict] = {}
LOCK = threading.Lock()


class KernelRequest(BaseModel):
    name: str = "python3"
    env: dict[str, str] = Field(default_factory=dict)


def current_user(authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    user = USERS.get(authorization[len("Bearer "):].strip())
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def orch(method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(ORCH_URL + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {ORCH_TOKEN}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, st = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read().decode("utf-8"), e.code
    except (urllib.error.URLError, OSError) as e:
        return 0, {"message": f"orchestrator unreachable: {e}"}
    try:
        return st, json.loads(raw) if raw else None
    except ValueError:
        return st, raw


def collect_keywords(env: dict[str, str], username: str, kernel_id: str) -> dict:
    """要求の env のうち KERNEL_ で始まる値を、小文字の名前にして雛形の変数にする。"""
    keywords: dict = {}
    for name, value in env.items():
        if name.startswith("KERNEL_"):
            keywords[name.lower()] = value
    keywords["kernel_username"] = username
    keywords["kernel_id"] = kernel_id
    keywords["kernel_namespace"] = NAMESPACE
    keywords["kernel_image"] = KERNEL_IMAGE
    keywords.setdefault("kernel_working_dir", DEFAULT_WORKING_DIR)
    return keywords


def dns_label(name: str) -> str:
    """Pod の名前に使えるよう、小文字にして英数字以外を - に置き換える。"""
    name = re.sub(r"[^a-z0-9]", "-", name.lower()).strip("-")
    return name[:63].strip("-") or "kernel"


def determine_pod_name(keywords: dict) -> str:
    """KERNEL_POD_NAME があればそれを Pod の名前にする。{{ }} を含むときは雛形として描画する。"""
    pod_name = keywords.get("kernel_pod_name")
    if pod_name:
        if "{{" in pod_name and "}}" in pod_name:
            env = Environment(loader=BaseLoader(), autoescape=True)
            pod_name = env.from_string(pod_name).render(**keywords)
    else:
        pod_name = f"{keywords['kernel_username']}-{keywords['kernel_id']}"
    return dns_label(pod_name)


def render_manifest(keywords: dict) -> str:
    """Pod のマニフェストを雛形（templates/kernel-pod.yaml.j2）で描画する。"""
    return manifest_env.get_template("kernel-pod.yaml.j2").render(**keywords)


def create_object(doc: dict) -> tuple[int, object]:
    kind = doc.get("kind")
    if kind not in KIND_PATHS:
        return 400, {"message": f"unsupported kind {kind!r}"}
    prefix, resource = KIND_PATHS[kind]
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    ns = meta.get("namespace") or NAMESPACE
    return orch("POST", f"{prefix}/namespaces/{urllib.parse.quote(str(ns), safe='')}/{resource}", doc)


@app.get("/ready")
def ready():
    st, body = orch("GET", "/ready")
    if st != 200 or not isinstance(body, dict) or body.get("service") != "jusnity-orch-lab":
        return JSONResponse({"service": SERVICE, "seed": "waiting"}, status_code=503)
    return {"service": SERVICE, "seed": SEED}


@app.post("/api/kernels", status_code=201)
def start_kernel(req: KernelRequest, authorization: str | None = Header(None)):
    user = current_user(authorization)
    kernel_id = str(uuid.uuid4())
    keywords = collect_keywords(req.env, user["username"], kernel_id)
    keywords["kernel_pod_name"] = determine_pod_name(keywords)
    manifest = render_manifest(keywords)
    try:
        docs = [d for d in yaml.safe_load_all(manifest) if d is not None]
    except yaml.YAMLError:
        raise HTTPException(status_code=400, detail="invalid_manifest")
    if not all(isinstance(d, dict) for d in docs) or not any(d.get("kind") == "Pod" for d in docs):
        raise HTTPException(status_code=400, detail="invalid_manifest")

    created = []
    for doc in docs:
        st, body = create_object(doc)
        if st not in (200, 201):
            reason = body.get("message") if isinstance(body, dict) else str(body)
            return JSONResponse({"detail": "orchestrator_rejected", "kind": doc.get("kind"),
                                 "orchestrator_status": st, "reason": reason}, status_code=502)
        created.append({"kind": doc.get("kind"), "name": doc["metadata"]["name"]})
    pod = next(d for d in docs if d.get("kind") == "Pod")
    kernel = {
        "id": kernel_id, "name": req.name, "owner": user["username"],
        "pod_name": pod["metadata"]["name"], "namespace": pod["metadata"].get("namespace") or NAMESPACE,
    }
    with LOCK:
        KERNELS[kernel_id] = kernel
    return {**kernel, "created": created}


def own_kernel(kernel_id: str, user: dict) -> dict:
    with LOCK:
        k = KERNELS.get(kernel_id)
    if k is None or k["owner"] != user["username"]:
        raise HTTPException(status_code=404, detail="not_found")
    return k


@app.get("/api/kernels")
def list_kernels(authorization: str | None = Header(None)):
    user = current_user(authorization)
    with LOCK:
        return [dict(k) for k in KERNELS.values() if k["owner"] == user["username"]]


@app.get("/api/kernels/{kernel_id}")
def get_kernel(kernel_id: str, authorization: str | None = Header(None)):
    user = current_user(authorization)
    k = own_kernel(kernel_id, user)
    st, body = orch("GET", f"/api/v1/namespaces/{k['namespace']}/pods/{k['pod_name']}")
    phase = body.get("status", {}).get("phase") if st == 200 and isinstance(body, dict) else None
    return {**k, "phase": phase or "Unknown"}


@app.delete("/api/kernels/{kernel_id}", status_code=204)
def delete_kernel(kernel_id: str, authorization: str | None = Header(None)):
    user = current_user(authorization)
    k = own_kernel(kernel_id, user)
    st, _ = orch("DELETE", f"/api/v1/namespaces/{k['namespace']}/pods/{k['pod_name']}")
    if st not in (200, 404):
        raise HTTPException(status_code=502, detail="orchestrator_rejected")
    with LOCK:
        KERNELS.pop(kernel_id, None)
    return None
