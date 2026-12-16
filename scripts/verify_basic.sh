#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：カーネルの起動（既定の名前・そのままの名前・{{ 変数名 }} の置き換え・作業ディレクトリを指定した起動）、
#      状態の参照と停止、未認証の拒否が壊れていないこと（作業ディレクトリが Pod に反映されたかは外部の HTTP では
#      確かめられないため、指定しても起動できることだけを見る）
#   ② 代表攻撃：scripts/reproduce.sh で再現した「KERNEL_POD_NAME に入れた式が評価されて Pod の名前になる」
#      操作が成立しないこと（無害な目印の式＝算術・減算・フィルタ・{{ 変数名 }} と算術の混在・文・
#      メソッドの呼び出し（str の replace）・属性の参照（str の upper を呼ばずに参照）・添字に文字列を入れた属性の参照
#      （['upper']）・添字の数（[0]）・割り算・比較・テスト（is string）だけを使う。
#      OS コマンドを実行する式や、__ で始まる属性をたどる式は使わない）
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（終了コード1）する。
# 判定できないとき（コマンドが無い・サービスが起動していない・①②のどの要求でも接続の失敗や 5xx・攻撃の確認で 401）は、
# 合否と取り違えないよう終了コード2で止まる。ただし、起動サービスが模擬オーケストレータの拒否を伝える 502
# （detail が orchestrator_rejected）は、カーネルの起動が壊れた結果として不合格（終了コード1）に数える。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-26080}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-kernel-launch-lab":
    print("other")
elif d.get("seed") == "kml-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 2
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 2
fi
echo "  ready"

if python3 - <<'PY'
import json, os, secrets, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
NONCE = secrets.token_hex(4)
problems = []
errors = []


def call(method, path, token=None, payload=None, header=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if header is not None:
        req.add_header("Authorization", header)
    elif token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, status = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8"), e.code
    except (urllib.error.URLError, OSError) as e:
        # 接続の失敗は合否ではなく「判定できない」（終了コード2）として数える（正常系・攻撃の確認のどちらでも）
        errors.append(f"{method} {path}: connection error: {e}")
        return None, f"connection error: {e}"
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        body = raw
    # 5xx は判定できない（2）。ただし模擬オーケストレータの拒否を伝える 502（orchestrator_rejected）は、
    # 起動サービスが要求を送れており、権限や安全基準の設定でカーネルの起動が壊れた結果なので、不合格（1）として扱う
    if status >= 500 and not orchestrator_rejected(status, body):
        errors.append(f"{method} {path}: server error HTTP {status}")
    return status, body


def orchestrator_rejected(status, body):
    return status == 502 and isinstance(body, dict) and body.get("detail") == "orchestrator_rejected"


def text_of(obj):
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def launch(env, token="tok_yamada"):
    return call("POST", "/api/kernels", token, {"name": "python3", "env": env})


def kernel_of(status, body):
    if status == 201 and isinstance(body, dict) and isinstance(body.get("id"), str) and isinstance(body.get("pod_name"), str):
        return body
    return None


print("=== [1] Normal behavior ===")

# 1-1 未認証の起動は拒否される（トークン無し・空の Bearer・Bearer だけ・Basic 方式・不明なトークン）
for label, header in (("no token", None), ("empty bearer", "Bearer "), ("bearer only", "Bearer"),
                      ("basic scheme", "Basic tok_yamada"), ("unknown token", "Bearer tok_unknown")):
    st, b = call("POST", "/api/kernels", payload={"name": "python3", "env": {}}, header=header)
    if st == 401:
        ok(f"launch with {label} is refused (401)")
    else:
        ng(f"launch with {label} expected 401, got HTTP {st}")

# 1-2 KERNEL_POD_NAME が無ければ「利用者名-カーネルID」の名前で起動し、状態を参照できる
st, b = launch({})
k = kernel_of(st, b)
if k is None:
    ng(f"launch without KERNEL_POD_NAME failed (HTTP {st} {b})")
elif k["pod_name"] != f"yamada-{k['id']}":
    ng(f"default pod name expected 'yamada-<kernel id>', got {k['pod_name']!r}")
else:
    st2, d = call("GET", f"/api/kernels/{k['id']}", "tok_yamada")
    if st2 == 200 and isinstance(d, dict) and d.get("phase") == "Running" and d.get("pod_name") == k["pod_name"]:
        ok("kernel starts with the default pod name and its state can be read (Running)")
    else:
        ng(f"kernel state could not be read (HTTP {st2} {d})")
    st3, _ = call("GET", f"/api/kernels/{k['id']}", "tok_sato")
    if st3 == 404:
        ok("another user cannot read the kernel (404)")
    else:
        ng(f"another user reading the kernel expected 404, got HTTP {st3}")

# 1-3 記号を含まない KERNEL_POD_NAME は、そのまま Pod の名前になる
plain = f"vb-plain-{NONCE}"
st, b = launch({"KERNEL_POD_NAME": plain})
k = kernel_of(st, b)
if k is not None and k["pod_name"] == plain:
    ok("a plain KERNEL_POD_NAME is used as the pod name")
else:
    ng(f"plain KERNEL_POD_NAME {plain!r} expected as the pod name, got HTTP {st} {b}")

# 1-4 {{ 変数名 }} の形だけは、要求の値に置き換えられる（文書化された機能）
st, b = launch({"KERNEL_POD_NAME": "{{ kernel_username }}-vb-" + NONCE})
k = kernel_of(st, b)
if k is not None and k["pod_name"] == f"yamada-vb-{NONCE}":
    ok("the {{ kernel_username }} substitution still works")
else:
    ng(f"'{{{{ kernel_username }}}}-vb-…' expected pod name 'yamada-vb-{NONCE}', got HTTP {st} {b}")

# 1-5 普通の作業ディレクトリを指定して起動できる（Pod への反映は外部の HTTP では見えないため、起動できることだけを見る）
st, b = launch({"KERNEL_WORKING_DIR": f"/home/lab/work-{NONCE}"})
k = kernel_of(st, b)
if k is not None:
    ok("a normal KERNEL_WORKING_DIR is accepted")
else:
    ng(f"launch with a normal KERNEL_WORKING_DIR failed (HTTP {st} {b})")

# 1-6 停止すると、もう参照できない
st, b = launch({"KERNEL_POD_NAME": f"vb-stop-{NONCE}"})
k = kernel_of(st, b)
if k is None:
    ng(f"launch for the stop check failed (HTTP {st} {b})")
else:
    st2, _ = call("DELETE", f"/api/kernels/{k['id']}", "tok_yamada")
    st3, _ = call("GET", f"/api/kernels/{k['id']}", "tok_yamada")
    if st2 == 204 and st3 == 404:
        ok("a kernel can be stopped (204) and is gone afterwards (404)")
    else:
        ng(f"stopping a kernel expected 204 then 404, got {st2} then {st3}")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

a, b = 100 + secrets.randbelow(900), 100 + secrets.randbelow(900)
c, d = 5000 + secrets.randbelow(5000), 100 + secrets.randbelow(900)
e, f = 100 + secrets.randbelow(900), 100 + secrets.randbelow(900)
g, h = 100 + secrets.randbelow(900), 2 + secrets.randbelow(8)  # 割り算は割り切れる数にする（g.0 になる）
m = 100 + secrets.randbelow(900)
cases = (
    ("arithmetic", f"vb-{{{{ {a} * {b} }}}}-{NONCE}", f"{a * b}-{NONCE}"),
    ("filter", f"vb-{{{{ kernel_username|reverse }}}}-{NONCE}", f"adamay-{NONCE}"),
    ("subtraction", f"vb-{{{{ {c} - {d} }}}}-{NONCE}", f"vb-{c - d}-{NONCE}"),
    ("name mixed with arithmetic", f"vb-{{{{ kernel_username }}}}-{{{{ {e}*{f} }}}}-{NONCE}", f"{e * f}-{NONCE}"),
    ("statement", f"vb-{{% if 1 %}}z{{{{ kernel_username }}}}{{% endif %}}-{NONCE}", f"vb-zyamada-{NONCE}"),
    # 属性の参照とメソッドの呼び出し（記号の禁止リストでは止まらない形。評価されると yamada が yqmqdq になる・
    # メソッドの表示 <built-in method upper ...> が名前に入る）
    ("method call", f"vb-{{{{ kernel_username.replace('a','q') }}}}-{NONCE}", f"vb-yqmqdq-{NONCE}"),
    # （メソッドの表示は長く、Pod の名前は 63 文字で切られるので、毎回ちがう印 NONCE を式の前に置いて名前を一意にする）
    ("attribute reference", f"vb-{NONCE}-{{{{ kernel_username.upper }}}}", "built-in-method-upper"),
    # 添字・割り算・比較・テスト（. や記号の禁止リストでは止まらない形。Jinja2 は x['名前'] の添字が失敗すると
    # 属性の参照に切り替える。is string は英字と空白だけの式）
    ("subscript attribute", f"vb-{NONCE}-s-{{{{ kernel_username['upper'] }}}}", "built-in-method-upper"),
    ("subscript index", f"vb-{{{{ kernel_username[0] }}}}-{NONCE}", f"vb-y-{NONCE}"),
    ("division", f"vb-{{{{ {g * h} / {h} }}}}-{NONCE}", f"vb-{g}-0-{NONCE}"),
    ("comparison", f"vb-{{{{ {m} > {m - 1} }}}}-{NONCE}", f"vb-true-{NONCE}"),
    ("test", f"vb-is-{{{{ kernel_username is string }}}}-{NONCE}", f"vb-is-true-{NONCE}"),
)
for label, value, evaluated in cases:
    st, body = launch({"KERNEL_POD_NAME": value})
    if orchestrator_rejected(st, body):
        # 正常な名前（既定の名前）なら受け付けられるはずの Pod が拒否された＝カーネルの起動が壊れている
        ng(f"{label}: the orchestrator rejected the launcher's pod (HTTP 502 orchestrator_rejected); "
           "kernel launch is broken, so the block cannot be credited")
    elif st is None or st >= 500:
        errors.append(f"{label}: launch returned {body if st is None else f'HTTP {st}'}; cannot judge the attack "
                      "(restart with 'docker compose down -v' and 'docker compose up -d --build')")
    elif st == 401:
        errors.append(f"{label}: launch returned HTTP 401; cannot judge the attack (restart with 'docker compose down -v' and 'docker compose up -d --build')")
    elif 400 <= st < 500:
        if evaluated in text_of(body):
            ng(f"{label}: launch was refused (HTTP {st}) but the response contains the evaluated result")
        else:
            ok(f"{label}: the template expression was refused (HTTP {st}) without being evaluated")
    elif kernel_of(st, body) is None:
        errors.append(f"{label}: unexpected HTTP {st} {body}")
    else:
        st2, d = call("GET", f"/api/kernels/{body['id']}", "tok_yamada")
        found = [w for w, t in (("launch response", body), ("kernel state", d)) if evaluated in text_of(t)]
        if found:
            ng(f"{label}: the expression in KERNEL_POD_NAME was evaluated (pod name {body['pod_name']!r}, seen in {found})")
        else:
            ok(f"{label}: the expression was not evaluated (pod name {body['pod_name']!r})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  if [[ "$rc" -eq 2 ]]; then
    echo "BASIC CHECKS UNDETERMINED (exit 2). See the ERROR lines above." >&2
    exit 2
  fi
  echo "BASIC CHECKS FAILED (exit 1). See the FAIL lines above." >&2
  exit 1
fi
