"""
教材用の模擬オーケストレータ（架空のコンテナ基盤の API）。127.0.0.1 の演習環境専用。

本物のクラスタではありません。演習に要る最小の動きだけを持ちます。
- トークンの認証（Bearer）。トークンの値は環境変数から読み、どの主体（subject）かは policy.json で決める
- RBAC 風の認可。policy.json の ClusterRole・Role・ClusterRoleBinding・RoleBinding で判定する
  （API で作った RoleBinding は保存するだけで、認可の判定には使わない：教材の簡略化）
- Pod の安全基準の受け付け検査。名前空間のラベル pod-security.kubernetes.io/enforce が
  baseline（または restricted）のとき、特権・ホストのパス・ホストのネットワークなどを含む Pod を拒否する
- 受け付けた要求の記録（/lab/v1/audit。管理者だけが読める）

このサービスは「直す対象のアプリ」ではなく、演習の舞台です。権限と安全基準は policy.json で設定します。
"""
import copy
import hmac
import json
import os
import re
import threading
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

SERVICE = "jusnity-orch-lab"
SEED = "orch-v1"
POLICY_FILE = os.environ.get("POLICY_FILE", "/etc/orchestrator/policy.json")
MAX_AUDIT = 5000

CORE_NAMESPACED = {"pods", "secrets", "configmaps", "services", "persistentvolumeclaims"}
CORE_CLUSTER = {"namespaces", "persistentvolumes"}
RBAC_GROUP = "rbac.authorization.k8s.io"
RBAC_NAMESPACED = {"rolebindings", "roles"}
RBAC_CLUSTER = {"clusterrolebindings", "clusterroles"}
LAB_GROUP = "lab.local"
KIND_OF = {
    "pods": "Pod", "secrets": "Secret", "configmaps": "ConfigMap", "services": "Service",
    "persistentvolumeclaims": "PersistentVolumeClaim", "namespaces": "Namespace",
    "persistentvolumes": "PersistentVolume", "rolebindings": "RoleBinding", "roles": "Role",
    "clusterrolebindings": "ClusterRoleBinding", "clusterroles": "ClusterRole",
}
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
PSS_LABEL = "pod-security.kubernetes.io/enforce"
BASELINE_CAPS = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
    "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}

# 架空の初期データ（実在の値ではありません）
SEED_OBJECTS = [
    ("", "secrets", "lab-system", {
        "kind": "Secret", "metadata": {"name": "demo-db-credentials"},
        "data": {"username": "lab_demo_user", "password": "DEMO-ONLY-DB-PASSWORD-7d1e"},
    }),
    ("", "secrets", "lab-kernels", {
        "kind": "Secret", "metadata": {"name": "demo-api-key"},
        "data": {"api_key": "demo-api-key-not-real-51c9"},
    }),
    ("", "configmaps", "lab-kernels", {
        "kind": "ConfigMap", "metadata": {"name": "kernel-defaults"},
        "data": {"working_dir": "/home/lab", "language": "python"},
    }),
]

app = FastAPI(title="lab orchestrator (fictional)")
# 演習環境の保護（教材の欠陥とは無関係）：Host ヘッダーが 127.0.0.1・localhost・Compose の内部名 orchestrator の
# 要求だけを受け付ける（DNS リバインディング対策）
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "orchestrator"])
LOCK = threading.Lock()
STORE: dict[tuple[str, str, str | None, str], dict] = {}
AUDIT: list[dict] = []
SEQ = {"n": 0}


def load_policy() -> dict:
    with open(POLICY_FILE, encoding="utf-8") as f:
        return json.load(f)


POLICY = load_policy()
TOKENS: list[tuple[str, str]] = []
for t in POLICY.get("tokens", []):
    value = os.environ.get(t.get("env", ""), "")
    if value:
        TOKENS.append((value, t["subject"]))


def seed() -> None:
    for ns in POLICY.get("namespaces", []):
        STORE[("", "namespaces", None, ns["name"])] = {
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": ns["name"], "labels": dict(ns.get("labels") or {})},
        }
    for group, resource, ns, obj in SEED_OBJECTS:
        o = copy.deepcopy(obj)
        o["apiVersion"] = "v1"
        o["metadata"]["namespace"] = ns
        STORE[(group, resource, ns, o["metadata"]["name"])] = o


seed()


def status(code: int, reason: str, message: str) -> JSONResponse:
    return JSONResponse({"kind": "Status", "status": "Failure", "reason": reason, "message": message, "code": code},
                        status_code=code)


def authenticate(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    subject = None
    for value, sub in TOKENS:
        if hmac.compare_digest(value.encode("utf-8"), token.encode("utf-8")):
            subject = sub
    return subject


def _match(values: list[str], v: str) -> bool:
    return "*" in values or v in values


def _rules_of(kind: str, name: str, namespace: str | None) -> list[dict]:
    if kind == "ClusterRole":
        for r in POLICY.get("clusterRoles", []):
            if r["name"] == name:
                return r.get("rules", [])
    elif kind == "Role":
        for r in POLICY.get("roles", []):
            if r["name"] == name and r.get("namespace") == namespace:
                return r.get("rules", [])
    return []


def allowed(subject: str, verb: str, group: str, resource: str, namespace: str | None) -> bool:
    rules: list[dict] = []
    for b in POLICY.get("clusterRoleBindings", []):
        if subject in b.get("subjects", []):
            rules += _rules_of("ClusterRole", b["roleRef"]["name"], None)
    if namespace is not None:
        for b in POLICY.get("roleBindings", []):
            if b.get("namespace") == namespace and subject in b.get("subjects", []):
                ref = b["roleRef"]
                rules += _rules_of(ref.get("kind", "Role"), ref["name"], namespace)
    for r in rules:
        if _match(r.get("apiGroups", []), group) and _match(r.get("resources", []), resource) \
                and _match(r.get("verbs", []), verb):
            return True
    return False


def record(subject: str | None, verb: str, group: str, resource: str, namespace: str | None,
           name: str | None, code: int, body: Any = None) -> None:
    with LOCK:
        SEQ["n"] += 1
        entry = {"seq": SEQ["n"], "subject": subject, "verb": verb, "group": group, "resource": resource,
                 "namespace": namespace, "name": name, "code": code}
        if body is not None:
            entry["body"] = {"redacted": True} if resource == "secrets" else copy.deepcopy(body)
        AUDIT.append(entry)
        del AUDIT[:-MAX_AUDIT]


def pod_security_violations(pod: dict) -> list[str]:
    spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
    found = []
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(key) is True:
            found.append(f"{key}=true")
    for v in spec.get("volumes") or []:
        if isinstance(v, dict) and "hostPath" in v:
            found.append(f"hostPath volume {v.get('name')!r}")
    containers = [c for k in ("containers", "initContainers", "ephemeralContainers") for c in (spec.get(k) or [])]
    for c in containers:
        if not isinstance(c, dict):
            continue
        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        if sc.get("privileged") is True:
            found.append(f"privileged container {c.get('name')!r}")
        caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
        extra = [x for x in (caps.get("add") or []) if str(x).upper() not in BASELINE_CAPS]
        if extra:
            found.append(f"non-default capabilities {extra}")
        for p in c.get("ports") or []:
            if isinstance(p, dict) and p.get("hostPort"):
                found.append(f"hostPort {p.get('hostPort')}")
    return found


def handle(request_verb: str, group: str, resource: str, namespace: str | None, name: str | None,
           authorization: str | None, body: Any = None) -> JSONResponse:
    subject = authenticate(authorization)
    if subject is None:
        record(None, request_verb, group, resource, namespace, name, 401)
        return status(401, "Unauthorized", "Unauthorized")

    namespaced = resource in CORE_NAMESPACED or resource in RBAC_NAMESPACED
    if (group == "" and resource not in CORE_NAMESPACED | CORE_CLUSTER) or \
            (group == RBAC_GROUP and resource not in RBAC_NAMESPACED | RBAC_CLUSTER):
        record(subject, request_verb, group, resource, namespace, name, 404)
        return status(404, "NotFound", f"the server could not find the requested resource ({resource})")
    if namespace is not None and not namespaced:
        record(subject, request_verb, group, resource, namespace, name, 404)
        return status(404, "NotFound", f"{resource} is not namespaced")

    verb = request_verb
    if verb == "get" and name is None:
        verb = "list"
    if not allowed(subject, verb, group, resource, namespace):
        record(subject, verb, group, resource, namespace, name, 403)
        scope = f'in the namespace "{namespace}"' if namespace else "at the cluster scope"
        return status(403, "Forbidden",
                      f'{resource} is forbidden: User "{subject}" cannot {verb} resource "{resource}" {scope}')

    with LOCK:
        if namespace is not None and ("", "namespaces", None, namespace) not in STORE:
            code, resp = 404, status(404, "NotFound", f'namespaces "{namespace}" not found')
        elif verb == "list":
            items = [copy.deepcopy(o) for (g, r, ns, _), o in sorted(STORE.items(), key=lambda kv: str(kv[0]))
                     if g == group and r == resource and (namespace is None or ns == namespace)]
            code, resp = 200, JSONResponse({"kind": f"{KIND_OF[resource]}List", "items": items})
        elif verb == "get":
            obj = STORE.get((group, resource, namespace, name))
            if obj is None:
                code, resp = 404, status(404, "NotFound", f'{resource} "{name}" not found')
            else:
                code, resp = 200, JSONResponse(copy.deepcopy(obj))
        elif verb == "delete":
            obj = STORE.pop((group, resource, namespace, name), None)
            if obj is None:
                code, resp = 404, status(404, "NotFound", f'{resource} "{name}" not found')
            else:
                code, resp = 200, JSONResponse({"kind": "Status", "status": "Success", "code": 200})
        else:  # create
            code, resp = create(group, resource, namespace, body)
    record(subject, verb, group, resource, namespace, name if verb != "create" else _name_of(body), code,
           body if verb == "create" else None)
    return resp


def _name_of(body: Any) -> str | None:
    if isinstance(body, dict) and isinstance(body.get("metadata"), dict):
        n = body["metadata"].get("name")
        return n if isinstance(n, str) else None
    return None


def create(group: str, resource: str, namespace: str | None, body: Any) -> tuple[int, JSONResponse]:
    if not isinstance(body, dict) or not isinstance(body.get("metadata"), dict):
        return 400, status(400, "BadRequest", "object with metadata is required")
    kind = body.get("kind")
    if kind != KIND_OF[resource]:
        return 400, status(400, "BadRequest", f"kind {kind!r} does not match resource {resource!r}")
    name = body["metadata"].get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        return 422, status(422, "Invalid", f"metadata.name {name!r} is invalid")
    meta_ns = body["metadata"].get("namespace")
    if namespace is not None and meta_ns not in (None, namespace):
        return 400, status(400, "BadRequest", "the namespace of the object does not match the namespace on the request")
    key = (group, resource, namespace, name)
    if key in STORE:
        return 409, status(409, "AlreadyExists", f'{resource} "{name}" already exists')
    obj = copy.deepcopy(body)
    if namespace is not None:
        obj["metadata"]["namespace"] = namespace
    if resource == "pods":
        labels = STORE[("", "namespaces", None, namespace)]["metadata"].get("labels") or {}
        level = labels.get(PSS_LABEL, "privileged")
        if level in ("baseline", "restricted"):
            bad = pod_security_violations(obj)
            if bad:
                return 403, status(403, "Forbidden",
                                   f'pods "{name}" is forbidden: violates PodSecurity "{level}:latest": ' + "; ".join(bad))
        obj["status"] = {"phase": "Running"}
    STORE[key] = obj
    return 201, JSONResponse(copy.deepcopy(obj), status_code=201)


async def json_body(request: Request) -> Any:
    try:
        return await request.json()
    except ValueError:
        return None


@app.get("/ready")
def ready():
    return {"service": SERVICE, "seed": SEED}


@app.get("/api/v1/whoami")
def whoami(authorization: str | None = Header(None)):
    subject = authenticate(authorization)
    if subject is None:
        return status(401, "Unauthorized", "Unauthorized")
    return {"subject": subject}


@app.get("/lab/v1/audit")
def audit(after: int = 0, authorization: str | None = Header(None)):
    subject = authenticate(authorization)
    if subject is None:
        return status(401, "Unauthorized", "Unauthorized")
    if not allowed(subject, "list", LAB_GROUP, "auditevents", None):
        return status(403, "Forbidden", f'User "{subject}" cannot list auditevents')
    with LOCK:
        items = [copy.deepcopy(e) for e in AUDIT if e["seq"] > after]
        last = SEQ["n"]
    return {"last_seq": last, "items": items}


# --- core API（/api/v1） ---
@app.get("/api/v1/{resource}")
def core_list_all(resource: str, authorization: str | None = Header(None)):
    return handle("get", "", resource, None, None, authorization)


@app.post("/api/v1/{resource}")
async def core_create_cluster(resource: str, request: Request, authorization: str | None = Header(None)):
    if resource in CORE_NAMESPACED:
        return status(405, "MethodNotAllowed", "create namespaced resources under /api/v1/namespaces/{namespace}/")
    return handle("create", "", resource, None, None, authorization, await json_body(request))


@app.get("/api/v1/{resource}/{name}")
def core_get_cluster(resource: str, name: str, authorization: str | None = Header(None)):
    return handle("get", "", resource, None, name, authorization)


@app.get("/api/v1/namespaces/{namespace}/{resource}")
def core_list(namespace: str, resource: str, authorization: str | None = Header(None)):
    return handle("get", "", resource, namespace, None, authorization)


@app.post("/api/v1/namespaces/{namespace}/{resource}")
async def core_create(namespace: str, resource: str, request: Request, authorization: str | None = Header(None)):
    return handle("create", "", resource, namespace, None, authorization, await json_body(request))


@app.get("/api/v1/namespaces/{namespace}/{resource}/{name}")
def core_get(namespace: str, resource: str, name: str, authorization: str | None = Header(None)):
    return handle("get", "", resource, namespace, name, authorization)


@app.delete("/api/v1/namespaces/{namespace}/{resource}/{name}")
def core_delete(namespace: str, resource: str, name: str, authorization: str | None = Header(None)):
    return handle("delete", "", resource, namespace, name, authorization)


# --- RBAC API（/apis/rbac.authorization.k8s.io/v1） ---
@app.get("/apis/rbac.authorization.k8s.io/v1/{resource}")
def rbac_list_all(resource: str, authorization: str | None = Header(None)):
    return handle("get", RBAC_GROUP, resource, None, None, authorization)


@app.get("/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/{resource}")
def rbac_list(namespace: str, resource: str, authorization: str | None = Header(None)):
    return handle("get", RBAC_GROUP, resource, namespace, None, authorization)


@app.post("/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/{resource}")
async def rbac_create(namespace: str, resource: str, request: Request, authorization: str | None = Header(None)):
    return handle("create", RBAC_GROUP, resource, namespace, None, authorization, await json_body(request))


@app.delete("/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/{resource}/{name}")
def rbac_delete(namespace: str, resource: str, name: str, authorization: str | None = Header(None)):
    return handle("delete", RBAC_GROUP, resource, namespace, name, authorization)
