# 0004: Admission Webhook サーバを廃止し CRD CEL & Validating/MutatingAdmissionPolicy へ統一

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/crds.md §4.3`, `docs/spec/architecture.md §2`
- **Related Milestone**: `M2.4`, `M5.3`, `M7.2`

## Context（背景・課題）

仕様 v3.0 時点では、7 つの Admission 拒否ルールと Opt-In `initContainer` 注入を `mado-controller` 内の Validating / Mutating Admission Webhook サーバで実装する想定だった。

しかし Admission Webhook サーバを運用すると以下の負荷・障害リスクが生じる：
1. Webhook 専用 HTTPS サーバと TLS 証明書ローテーション・CA Bundle 注入の管理が必要になる。
2. `failurePolicy: Fail` の Webhook で `mado-controller` が一時停止した際、クラスタ全体の Pod / CRD 作成が詰まるデッドロック事故のリスクがある。
3. Mado の対象環境は **最新安定版 Kubernetes 単一バージョン** であり、CRD CEL（`x-kubernetes-validations`）と `ValidatingAdmissionPolicy`（K8s 1.30+ GA）に加え、**`MutatingAdmissionPolicy` も K8s 1.36 で GA（`admissionregistration.k8s.io/v1`）** となっている。

## Decision（決定事項）

1. **`mado-controller` の Admission Webhook サーバを廃止し、以下 3 層の Kubernetes インプロセス CEL 検証・変更へ統一する**。
   - **CRD `x-kubernetes-validations`（CEL）**: 単一 CRD 内不変条件（`CtNetlinkDestroy + FailClosed` 禁止、重複 `authMethods`・空/`/0` `allowedClusterCIDRs` 禁止、`returnFlowTable < conntrack` 禁止、`spiffeBundleEndpoint.url` の非 `https` / SSRF 禁止、`StaticPartner` 更新戦略、`EgressNodeConfig` シングルトン `metadata.name == 'default'`）。
   - **`ValidatingAdmissionPolicy`（CEL）**: システム Namespace（`kube-system`, `mado-system`, CNI NS）保護や `EgressRoute` / `EgressBackend` 境界ルール（`mado-node-agent` 実行時チェックと二重防御）。
   - **`MutatingAdmissionPolicy`（K8s 1.36 GA）**: 直接抜去環境向け Opt-In `initContainer` 注入（システム NS 除外、`failurePolicy: Fail` でも `kube-apiserver` インプロセス実行のため Controller 停止で詰まらない）。
2. **純粋 Rust バリデータ（`mado-crd`）との併用**:
   - Reconciler 入口での多段防御（`CheckedSpec<Unvalidated -> Validated>`）と L1 単体テスト用に、`mado-crd` の純粋バリデータも引き続き維持する。
   - L2B（`setup-envtest`）では実 `kube-apiserver` へ CRD + `ValidatingAdmissionPolicy` + `MutatingAdmissionPolicy` を適用して CEL 式の動作を検証する。
3. **`ClusterProfile` の位置づけ**:
   - SIG-Multicluster 公式標準 CRD（`multicluster.x-k8s.io/v1alpha1`）を前提 CRD として同梱／利用する（外部 MCS コントローラ不要）。

## Alternatives Considered（検討した代替案）

- **Webhook サーバ維持**: 柔軟だが TLS 証明書・HTTPS サーバ・`failurePolicy: Fail` 障害リスクを背負う。クロスリソースの `EgressRoute` vs `EgressBackend` 検証は元から Reconcile 時に `Accepted=False` ＋ `BLACKHOLE_POOL_ID` で処理するため、Webhook を残す必然性がない。

## Consequences（影響・リスク）

- **良い点**: `mado-controller` から HTTP/HTTPS Webhook サーバと証明書管理が消滅し、純粋な K8s Reconciler + CSR Approver のみになる。Controller 停止時の Pod 作成詰まりリスクがゼロ。
- **注意点・制約**: SSRF のうち DNS Rebinding（ホスト名が解決後に内部 IP を指すケース）は CEL/Webhook いずれも Admission 時点では防げないため、実行時 HTTP クライアント側で接続先解決 IP 検証を必須とする。
