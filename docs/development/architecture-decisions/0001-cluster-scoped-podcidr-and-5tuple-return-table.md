# 0001: クラスタ単位 PodCIDR 検証 & 5-tuple 戻り表への転換

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/datapath.md §2, §4`, `docs/spec/security-auth.md §1–2`
- **Related Milestone**: `M0.4`, `M2.2`, `M4.5`, `M5.3`

## Context（背景・課題）

仕様 v2.5 では、Gateway でのノード単位 PodCIDR 検証（64B `PtSessionVal` インライン `v4/v6` マスク各 1 本）および O(1) Hash/LPM 戻り表を成立させるため、`Node.spec.podCIDRs`（最大 IPv4 1 本＋IPv6 1 本・静的割り当て）を前提とし、`SignedProofToken`（JWS 発行 API・3 重検証・JWKS 取得/緊急失効）・PodCIDR 所有権衝突ガード・3 段戻り表・`dual_router_flag` を導入していた。

しかし Cilium Multi-Pool IPAM 等の動的／エフェメラル PodCIDR 環境では、以下 3 点で構造的に破綻する。

1. 割り当て CIDR が `Node.spec.podCIDRs` ではなく CNI 固有リソース（`CiliumNode` 等）に入り、1 ノードに 1 ファミリ複数 CIDR が付く。
2. 最大 v4 1 本 + v6 1 本の 64B `PtSessionVal` に収まらず `400` で全拒否される。
3. 解放された CIDR が別ノードへ再割り当てされた際、旧ノードが最大 48–72h 有効な Proof を保持したまま生存しているため、所有権衝突ガードで新ノードが長時間拒否される。

## Decision（決定事項）

1. **Gateway の送信元検証をクラスタ単位（`allowedClusterCIDRs` LPM Trie）へ変更する**。
   - `PtSessionVal` からノード CIDR フィールドを排し、32B 構造体（`peer_ip` + `cluster_id` + `outer_af/port_shift/base_port_shifted/flags`）へ簡素化する。
   - `SignedProofToken` 発行プロトコル・JWKS 配信/緊急失効・PodCIDR 所有権衝突ガードを廃止する。
2. **Gateway の戻り経路を定常パスから 5-tuple 戻り表（Split TCP/UDP LRU、IPv4/IPv6 マップ分離）に一本化する**。
   - 3 段戻り表（Hash → LPM → Split LRU 自動降格）および `dual_router_flag` を廃止する。
   - **必須不変条件**:
     - 容量は `nf_conntrack` の **1.5〜2 倍**（例: TCP 2M + UDP 512k）。
     - 往路の確立済みヒット時は書込ゼロ。新規フローのみ **`BPF_NOEXIST`** で挿入し、既存フローの所有者上書きハイジャックを禁止する。
     - TCP FIN / RST 観測時に eBPF で能動削除（`bpf_map_delete_elem`）し、短命フローによる LRU 圧迫を防ぐ。
     - 追い出し検知メトリクス `mado_gateway_return_map_evictions_total > 0` を必須アラートとする。
3. **脅威モデルの明記**:
   - ワークロード Pod 侵害からの IP 偽装は `mado-node-agent` の静的 uRPF で 100% 遮断する。
   - クラスタ間の IP 偽装は Gateway の `allowedClusterCIDRs` で 100% 遮断する。
   - 非特権・`seccomp`・`readOnlyRootFilesystem` で封じ込めた `mado-router` コンテナ自体が侵害された場合の「同一クラスタ内他ノード Pod IP 偽装防止」のみをスコープ外として明示的に割り切る。

## Alternatives Considered（検討した代替案）

- **案 A（v2.5 維持）**: 静的 `Node.spec.podCIDR` 専用に限定。Cilium Multi-Pool IPAM 非対応となり「真の CNI 独立」を損なうため見送り。
- **案 B（CNI 固有 CRD 監視＋リアルタイム同期）**: `CiliumNode` 等へ依存し CNI 独立性と Controller 停止耐性を同時に壊すため却下。

## Consequences（影響・リスク）

- **良い点**: Cilium Multi-Pool IPAM / エフェメラル PodCIDR に 0ms・無再接続で完全対応。Proof/JWKS/衝突ガード/3 段戻り表/dual_router_flag が消え実装・運用複雑度が大幅に下がる。Worker 5,000 ノードの負荷増は 0。
- **注意点・制約**: Gateway 1 Pod あたり CPU +2〜8%（高 CPS 嵐で最大 ~15%）、メモリ +200〜320 MiB 増。LRU 追い出し対策（2 倍サイジング・FIN/RST 能動削除・`BPF_NOEXIST`・アラート）を必須不変条件として厳守する。
