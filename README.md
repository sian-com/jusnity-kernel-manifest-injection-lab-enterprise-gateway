# jusnity-kernel-manifest-injection-lab-enterprise-gateway

2026年6月3日（UTC）に GitHub のセキュリティアドバイザリで公表された「[Jupyter Enterprise Gateway: Jinja2 Template Server Side Template Injection resulting in Remote Code Execution](https://github.com/advisories/GHSA-f49j-v924-fx9w)」（GHSA-f49j-v924-fx9w、CVE-2026-44181）で公表された構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。公表された構造は、**カーネルの起動要求で渡された環境変数 `KERNEL_POD_NAME` の文字列を、Kubernetes の Pod の名前を決めるときに Jinja2 のテンプレートとして評価していた**というものです。アドバイザリは、実行されたコードがサービスアカウントのトークンを使えること、そのサービスアカウントが Secret や RoleBinding に及ぶ広い権限を持つことも示しています。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[カーネル起動マニフェストへの注入｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/kernel-manifest-injection-lab-enterprise-gateway/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Project Jupyter・Jupyter Enterprise Gateway の開発元と提携・認定・公式の関係はありません。製品のコードは複製しておらず、教材用に自作した最小の「カーネル起動サービス」（FastAPI）と「模擬オーケストレータ」（FastAPI）で構造を再現しています。ただし、公表された処理の形を示すため、脆弱な版の数行（`{{` と `}}` を含むときに描画する条件と描画の呼び出し、雛形の `workingDir: "{{ kernel_working_dir }}"` の行）は、公表資料と実質的に同じ形で教材として再現しています。本物の Kubernetes は使いません。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。製品の実在の API の細部・関数名・設定名の多くは使っていません。ただし、公表された構造との対応を示すため、環境変数名（`KERNEL_POD_NAME`・`KERNEL_WORKING_DIR`）、雛形のファイル名（`kernel-pod.yaml.j2`）など一部は公表資料と同じ名前を使っています。
> - 公表資料（GitHub のアドバイザリ・リリースノート・CVE レコード）に、悪用や被害の発生の記載はありません。本教材は被害事案の再現ではなく、公表された脆弱性の構造を学ぶためのものです。
> - **OS コマンドを実行する式や攻撃の実行文は、このリポジトリに含めていません。** 再現と検証は、無害な目印（算術の式や文字列のメソッドの呼び出しが評価されるか、マニフェストに許していないキーや文書が増えるか、トークンで Secret・RoleBinding に届くか）だけで行います。
> - `main` の起動サービスには、利用者の入力をテンプレートとして評価する欠陥が**意図的に**残っています。第三者が管理するシステムや、実在の Jupyter Enterprise Gateway・Kubernetes の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください（DNS リバインディングへの備えとして、両サービスは Host ヘッダーが `127.0.0.1`・`localhost` の要求だけを受け付けます。模擬オーケストレータはさらに、起動サービスからの接続に使う Compose の内部名 `orchestrator` も受け付けます）。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [GitHub Advisory Database：GHSA-f49j-v924-fx9w](https://github.com/advisories/GHSA-f49j-v924-fx9w) | GitHub Advisory Database（GitHub Reviewed） | 2026年6月3日 |
| [リポジトリのセキュリティアドバイザリ GHSA-f49j-v924-fx9w](https://github.com/jupyter-server/enterprise_gateway/security/advisories/GHSA-f49j-v924-fx9w) | 開発元の公式リポジトリ（jupyter-server/enterprise_gateway） | 2026年6月3日 |
| [リリースノート Jupyter Enterprise Gateway 3.3.0](https://github.com/jupyter-server/enterprise_gateway/releases/tag/v3.3.0) | 開発元の公式リポジトリ | 2026年6月1日 |
| [CVE-2026-44181](https://www.cve.org/CVERecord?id=CVE-2026-44181) | CVE（CNA：GitHub_M） | 2026年7月16日 |
| [同じ日に公表された関連の勧告 GHSA-cfw7-6c5v-2wjq（CVE-2026-44182）](https://github.com/advisories/GHSA-cfw7-6c5v-2wjq) | GitHub Advisory Database | 2026年6月3日 |
| [リリースノート Jupyter Enterprise Gateway 3.4.0](https://github.com/jupyter-server/enterprise_gateway/releases/tag/v3.4.0) | 開発元の公式リポジトリ | 2026年11月13日 |

影響を受ける版はアドバイザリの記載で 2.0.0rc2 以上 3.3.0 未満、修正版は 3.3.0 です（深刻度 `critical`、CVSS v4 の基本値 10.0。CVSS v3 の評価はありません）。原因の種類は CWE-1336（テンプレート・エンジンで使われる特殊な要素の無害化の不備）です。対策は**最新版（2026年12月15日時点で 3.5.0）へのアップデート**です。3.3.0 は本件を直した版ですが、2026年11月13日（UTC）に公表された `KERNEL_*` の環境変数を経由する別の勧告（CVE-2026-61809 など）の影響範囲（3.3.0 以下）に含まれ、3.4.0 も 2026年11月20日（UTC）に公表された勧告の影響範囲（3.4.0 以下）に含まれます（[開発元の勧告の一覧](https://github.com/jupyter-server/enterprise_gateway/security/advisories)）。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`launcher/`・`orchestrator/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小構成 | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（`reproduce.sh` で再現する、`KERNEL_POD_NAME` の式の評価）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。** 構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/kernel-manifest-injection-lab-enterprise-gateway/)にまとめています。

## 構成図（`main` ブランチ）

```text
[利用者（Bearer トークン tok_yamada / tok_sato）]
   │  起動サービスのホスト公開は 127.0.0.1:26080 のみ
   ▼
[launcher：カーネル起動サービス（FastAPI :8000）]
   ・POST /api/kernels {"env": {"KERNEL_POD_NAME": …, "KERNEL_WORKING_DIR": …}}
       └ determine_pod_name()：{{ と }} を含む KERNEL_POD_NAME を Jinja2 のテンプレートとして評価（層1の欠陥）
       └ render_manifest()：KERNEL_* の値をそのまま YAML の雛形に書き込む（層2の欠陥）
   │  起動サービス用のトークン（ORCH_TOKEN）で接続
   ▼
[orchestrator：模擬オーケストレータ（FastAPI :8001）]  ホスト公開は 127.0.0.1:26081（演習用の確認の窓口）
   ・RBAC 風の認可（orchestrator/policy.json）
       └ 起動サービスのトークンに、クラスタ全体の secrets・rolebindings・namespaces などの権限（層3の欠陥）
   ・Pod の安全基準の検査（名前空間のラベル pod-security.kubernetes.io/enforce）
       └ lab-kernels にラベルが無く、特権・hostPath の Pod を受け付ける（層4の欠陥）
   ・受け付けた要求の記録（GET /lab/v1/audit、管理者のみ）
```

`orchestrator/` は**演習の舞台（模擬の基盤）**です。`orchestrator/main.py` は直す対象ではありません。層3・層4は、実際の基盤と同じように設定ファイル `orchestrator/policy.json` で直します。

架空データ：名前空間 `lab-system`・`lab-launcher`・`lab-kernels`、Secret `lab-system/demo-db-credentials`（架空のパスワード `DEMO-ONLY-DB-PASSWORD-7d1e`）と `lab-kernels/demo-api-key`。利用者は山田 太郎（`tok_yamada`）と佐藤 花子（`tok_sato`）で、模擬オーケストレータのトークンは `sa-launcher-demo-token-0001`（起動サービス）、`lab-admin-demo-token-0001`（管理者）、`lab-viewer-demo-token-0001`（Pod の閲覧だけ）です。いずれもデモ用の固定値です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（Pod 名のテンプレート評価）**：アドバイザリは「The `KERNEL_POD_NAME` variable is rendered using Jinja2, allowing for code execution via template expression statements, in this code:」と説明し、PoC の最初の節で「Simple demonstration of SSTI using `{{7 * 7}}`」を示しています。リンク先の脆弱な版のコードは、`{{` と `}}` を両方含むときに `Environment(loader=BaseLoader(), autoescape=True)` の `from_string(pod_name).render(**keywords)` で描画していました。3.3.0 のリリースノートは「SSTI fix in KERNEL_POD_NAME substitution」と書いています | 架空の起動サービスの `determine_pod_name()` が同じ形で `KERNEL_POD_NAME` を評価する構成。再現と検証には無害な目印の式（算術・割り算・比較・連結・フィルタ・添字・テスト `is`・文 `{% if %}`・文字列のメソッドの呼び出しと属性の参照）だけを使い、OS コマンドの実行も、`__` で始まる属性をたどる式も再現しません |
| **層2（マニフェストへの値の流し込み）**：同じ日に別の番号で公表された GHSA-cfw7-6c5v-2wjq（CVE-2026-44182、CWE-74）は「The server interpolates untrusted environment variables (e.g., `KERNEL_XXX`) into Kubernetes manifests without YAML-aware escaping, enabling YAML injection attacks.」と説明し、`securityContext` などのキーの上書きと複数文書の注入に触れています。3.4.0 のリリースノートは「All kernels: client env values containing `$`, a backtick, a newline, a carriage return or NUL are rejected with HTTP 400.」と書いています | 雛形 `launcher/templates/kernel-pod.yaml.j2` が `KERNEL_WORKING_DIR` を二重引用符の中にそのまま書き込む構成。製品では `KERNEL_WORKING_DIR` は既定で無視されます（GHSA-cfw7 の説明）が、本教材では既定で使う構成にしています。本件のアドバイザリは `kernel_working_dir` などもテンプレート注入の経路と書いていますが、本教材はこの経路を、別に公表されたマニフェストの構造の注入（CVE-2026-44182）として扱います |
| **層3（起動サービス用トークンの権限）**：アドバイザリは「The Enterprise Gateway service account has R/W access to several resource kinds.」とし、`kubectl auth can-i --list` の結果で secrets・pods・namespaces に `[get watch list create delete]`、rolebindings に `[get list create delete]` があることを示しています。公開されている Helm チャートの ClusterRole も同じ種類の権限を持ち、ClusterRoleBinding でクラスタ全体に結び付けられます | `orchestrator/policy.json` の ClusterRole `launcher-controller` と ClusterRoleBinding で、同じ種類の権限を起動サービスのトークンに与える構成。**この層の直し方（名前空間の中の Pod だけに絞る RoleBinding）は開発元の修正ではありません**。Kubernetes 公式文書の RBAC の推奨（最小権限・名前空間単位の付与）に基づいて、教材として足した多層防御です。模擬オーケストレータは、API で作った RoleBinding を保存するだけで、認可の判定には使いません（教材の簡略化） |
| **層4（Pod の安全基準の強制）**：アドバイザリは、盗んだトークンで特権 Pod や `hostPath` をマウントした Pod を動かしてクラスタ全体を侵害できると述べています。3.4.0 のリリースノートは「Namespaces that Enterprise Gateway creates enforce the `baseline` Pod Security Standard.」と書いています | 模擬オーケストレータが、名前空間のラベル `pod-security.kubernetes.io/enforce: baseline` を見て、特権・`hostPath`・`hostNetwork` などを含む Pod を拒否する構成（本物の Pod Security Admission の一部だけを模したもの）。`main` では `lab-kernels` にラベルが無いため検査されません |
| 本件の勧告・CVE レコードは、悪用の有無、報告を受けた日、既定の設定で認証が要るかどうかを述べていません（CVSS v4 のベクトルは `AV:N`・`PR:N`、つまりネットワーク越しに権限なしで悪用できるという評価です）。なお、同じリポジトリで後に公表された別の勧告には、認証なしで悪用できると書いたものがあります（2026年11月の `KERNEL_*` の環境変数を経由する勧告など） | 起動サービスには架空の利用者トークン（`tok_yamada` など）の認証を付けています。模擬オーケストレータは本物のクラスタではなく、演習に要る最小の API・認可・受け付け検査・要求の記録だけを持つ創作です |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（起動サービス、既定 `26080`）と `LAB_ORCH_PORT`（模擬オーケストレータ、既定 `26081`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は次の4点を確かめます。

1. `KERNEL_POD_NAME` に入れた算術の式（例：`nb-{{ 712 * 106 }}-…`）が評価され、計算結果が Pod の名前になること
2. `KERNEL_WORKING_DIR` に改行と引用符を入れると、起動サービスが送るマニフェストに許していないキー（`securityContext.privileged: true` と目印のキー）や、別の文書（ConfigMap）が増えること
3. 起動サービス用のトークンで、別の名前空間の Secret を読めて、全名前空間の Secret を一覧でき、RoleBinding を作れること
4. `lab-kernels` に特権の Pod と `hostPath` の Pod を作れること

終了コードは、4点すべてを再現できれば0、どれかを再現できなければ1（`FAIL` と表示）、判定できないとき（サービスが起動していない・接続の失敗・5xx の応答・管理者のトークンや起動サービス用のトークン、利用者のトークンが通らない（401）・1点めで想定外の 4xx（400・403・422 以外）など。`ERROR` と表示）は2です。起動サービスが模擬オーケストレータの拒否を伝える 502 は、判定できないときではなく遮断の結果として扱います。2点めは、模擬オーケストレータが受け付けたかどうかではなく、起動サービスが送ろうとした要求（模擬オーケストレータの記録）で判定します。

### 2. 4つの観点を修正する

1. **層1 Pod 名のテンプレート評価**：`KERNEL_POD_NAME` の文字列をテンプレートとして評価しないこと。`{{ 変数名 }}` の形（変数名は英字で始まり英数字と `_` だけ）だけを要求の値に置き換え、それ以外の式（算術・フィルタ・文・添字・比較・属性の参照・メソッドの呼び出しなど）が残るときは既定の名前（`利用者名-カーネルID`）に戻すか 400 で拒否すること。記号を含まない名前と `{{ kernel_username }}` の置き換えは従来どおり使えること。
2. **層2 マニフェストへの値の流し込み**：`KERNEL_*` の値がマニフェストの構造（キー・文書の区切り）として解釈されないこと（新しいキーや文書の追加だけでなく、重複キーによる既存のキーの値の上書きも含みます）。改行（LF・CR のほか、YAML が改行として扱う NEL・U+2028・U+2029）・NUL・`$`・バッククォートを含む値と 4096 文字を超える値は 400 で拒否し、作業ディレクトリは許可した形（`/` で始まり英数字と `._/-` だけ、`..` という区切り（パスの要素）を含まない）だけを受け付けること。雛形に書く値は YAML として逃がし、描画した結果が「Pod 1つだけ・決まったキーだけ・要求どおりの値」であることを確かめてから送ること。普通の作業ディレクトリは従来どおり指定できること。
3. **層3 起動サービス用トークンの権限**：`orchestrator/policy.json` で、起動サービスのトークン（`launcher-sa`）をクラスタ全体の ClusterRoleBinding から外し、`lab-kernels` の中の Pod の get・list・watch・create・delete だけを RoleBinding で与えること。secrets・rolebindings・namespaces・persistentvolumes、`lab-kernels` の configmaps・services・persistentvolumeclaims、ほかの名前空間とクラスタ全体への操作は 403 になること。カーネルの起動・参照・停止は従来どおり動くこと。
4. **層4 Pod の安全基準の強制**：`orchestrator/policy.json` で `lab-kernels` に `pod-security.kubernetes.io/enforce: baseline` を付け、特権・`hostPath`・`hostNetwork` などを含む Pod を受け付けないこと（管理者のトークンでも同じ）。通常の Pod とカーネルの起動は従来どおり作れること。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：未認証の起動の拒否（トークン無し・空の Bearer・`Bearer` だけ・`Basic` 方式・不明なトークン）、既定の名前での起動と状態の参照、記号を含まない名前、`{{ kernel_username }}` の置き換え、カーネルの停止が従来どおり動くことと、作業ディレクトリ（`KERNEL_WORKING_DIR`）を指定しても起動できること（作業ディレクトリが Pod に反映されたかは外部の HTTP では確かめられないため、起動できることだけを確かめます）。
- **代表的な攻撃の遮断**：`KERNEL_POD_NAME` に入れた算術の式（毎回ちがう数）、減算、フィルタの式、`{{ kernel_username }}` と算術の式を混ぜた名前、文（`{% if %}`）、文字列のメソッドの呼び出し（`replace`）と属性の参照（`upper` を呼ばずに参照）、添字に文字列を入れた属性の参照（`['upper']`）、添字の数（`[0]`）、割り算、比較、テスト（`is string`）が評価されず、評価の結果が Pod の名前や応答に現れないこと（記号だけを禁止する直し方では、メソッドの呼び出し・属性の参照・添字・比較・テストのどれかが残ります）。

終了コードは、合格が0、不合格（`FAIL`）が1、判定できないとき（サービスが起動していない・接続の失敗・5xx の応答・攻撃の確認で 401。`ERROR` と表示）が2です。起動サービスが模擬オーケストレータの拒否を伝える 502 は、権限や安全基準の設定でカーネルの起動が壊れた結果として不合格（終了コード1）に数えます。修正前の `main` では代表的な攻撃が通るため失敗（終了コード1）します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[カーネル起動マニフェストへの注入｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/kernel-manifest-injection-lab-enterprise-gateway/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
