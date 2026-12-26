# Mado（窓）— CRD & Admission Policy（CEL）仕様（`mado.terassyi.net/v1alpha1`）

> 全体インデックス: [README.md](README.md) ｜ 関連: [security-auth.md](security-auth.md), [operations.md](operations.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0004](../development/architecture-decisions/0004-cel-admission-policies-instead-of-webhooks.md), [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md)

API Group: **`mado.terassyi.net/v1alpha1`**（5 CRD：`EgressGateway`, `EgressNodeConfig`, `EgressBackend`, `EgressRoute`, `EgressRouterConfig`）
外部参照標準 API: SIG-Multicluster **`ClusterProfile`**（`multicluster.x-k8s.io/v1alpha1`）、Kubernetes v1.37 GA **`PodCertificateRequest`** & **`ClusterTrustBundle`**（`certificates.k8s.io/v1`）

---

## 1. `EgressGateway`（Gateway クラスタ・Namespace-scoped）

`mado-gateway` が直接 Watch（読み取り専用最小 RBAC）する正本 CRD。

```yaml
apiVersion: mado.terassyi.net/v1alpha1
kind: EgressGateway
metadata:
  name: mado-gw-internet
  namespace: mado-system
spec:
  profile: SharedPool                  # SharedPool (HRW+HPA+Multi-IP) | StaticPartner (S=1固定レプリカ+専有/32)
  sharding:
    count: 4                           # <=2,000ノード: 1 / 5,000+ノード: 4..N (mado-gw-internet-s0..s3)
  replicasPerShard: 3                  # StaticPartner 時は maxSurge: 0, maxUnavailable: 1 (または N+1 予備IP必須)
  podDisruptionBudget:
    maxUnavailable: 1
  service:
    type: ClusterIP                    # ClusterIP (Pod IP 直接到達) | LoadBalancer (VIP 公開)
    port: 4433                         # 純粋 QUIC / HTTP/3 / RFC 9484 ポート (ADR 0008)
    ipFamilyPolicy: PreferDualStack
  egressInterface: net1                # Multus 外部 VLAN 直結 (または専用 NIC)
  nat:
    mode: StaticPool                   # StaticPool (ToR BGP 委譲) | Masquerade
    portRange: "1024-65535"
    fullyRandom: true                  # NF_NAT_RANGE_PROTO_RANDOM_FULLY 必須
    persistent: false                  # 送信元 IP 固定要件宛先のみ opt-in
    staticPool:
      ipv4CIDRs: ["203.0.113.0/26"]    # SharedPool: 4〜8 IP/Pod / StaticPartner: 1 IP/Pod (N+1 予備推奨)
      ipv6CIDRs: ["2001:db8:100::/120"]
      ipsPerReplica: 4
      bgpPostDrainCooldownSeconds: 10  # ドレイン完了後に BGP /32 Withdraw -> 10s クールダウン後に IP 再割当可
      bfd:                             # 無言 ToR / ラック断のサブ秒検知
        enabled: true
        intervalMs: 300
        multiplier: 3
    conntrack:
      maxEntries: 1048576              # ホスト nf_conntrack_max & buckets(=max/2) を Preflight 検証
      tcpEstablishedTimeout: 1800s
      tcpTimeWaitTimeout: 30s
      udpStreamTimeout: 30s
      notrackTunnelPort: true          # raw notrack で UDP/4433 の conntrack 消費 0
  returnFlowTable:                     # conntrack の 1.5〜2 倍を推奨 (CRD CEL で >= conntrack.maxEntries を検証)
    tcpMaxEntries: 2097152
    udpMaxEntries: 524288
  drain:
    timeoutSeconds: 60                 # terminationGracePeriodSeconds = timeout + bgpCooldown + 30s
    keepReadiness200DuringDrain: true  # SIGTERM 中も /readyz=200 OK 維持 (Cilium bpf_sock_destroy 防止)
  auditLog:
    enabled: false                     # 非規制クラスタ既定 false; PCI-DSS/SOC2 は enabled: true + UserspaceFlowEvents (NEW+DESTROY) 必須
    source: CtNetlinkDestroy           # CtNetlinkDestroy (高CPS 1フロー1イベント) | UserspaceFlowEvents (規制環境 NEW+DESTROY)
    sink: OtlpBatch                    # OtlpBatch | SyslogBatch (stdout JSON 禁止)
    onBufferFull: DropAndAlert         # DropAndAlert | FailClosed (CRD CEL で CtNetlinkDestroy + FailClosed は拒否)
  tls:
    fipsMode: false                    # true 時: aws-lc-fips + TLS 1.3 AES-GCM 強制
    minClientCertTTLMinutes: 5         # 回転嵐 DoS 防止下限 (1h 標準 SPIRE SVID 受容)
    maxClientCertTTLHours: 168         # 非 CRL PKI の長期鍵リスク制限 (SPIFFE 時は推奨 <= 24h)
    expiredCertGraceSeconds: 0         # 既存確立済みセッション延命専用 (新規ハンドシェイク絶対禁止!); 規制環境は 0 推奨, 最大 14400s
    clockSkewLeewaySeconds: 60
    identity:                          # 単一プロバイダ指定 (Phase 3 切替は Phase 1 acceptedServerVerifiers[] により単一ローリング置換)
      provider: KubernetesPKI          # 既定: KubernetesPKI | Opt-In: SpiffeWorkloadAPI (v0.2+)
      kubernetesPKI:
        mode: PodCertificateRequest    # PodCertificateRequest (K8s 1.37 GA) | SecretVolumeMount
        signerName: mado.terassyi.net/gateway-server
        # serverCertSecretRef: { name: gw-internet-tls } # SecretVolumeMount 選択時 (Secret RBAC ゼロ)
      # spiffeWorkloadAPI:
      #   socketPath: /run/spire/sockets/agent.sock
      #   svidHint: mado-gateway
      #   useFederatedBundles: true
    clientTrustBundles:                # K8s 1.37 GA ClusterTrustBundle (クラスタ別 1 オブジェクト厳守・フラット結合禁止; ADR 0009)
      - name: workload-a-pki
        clusterTrustBundleRef: { name: "mado.terassyi.net:workload-a" }
      - name: workload-b-pki
        clusterProfileRef:
          name: workload-b
          namespace: mado-system
          remoteClusterTrustBundle: { name: "mado.terassyi.net:workload-b" }
      - name: workload-c-spiffe-bundle # GW 非 SPIFFE 時の自動同期 (v0.2+, TLS 信頼ピン必須)
        spiffeBundleEndpoint:
          url: "https://spire-bundle.workload-c.corp/bundle"
          clusterTrustBundleRef: { name: "mado.terassyi.net:spire-endpoint-workload-c" }
  allowedClients:                      # クラスタ単位 (clusterName) で定義! 移行窓中は authMethods[] に並存可
    - clusterName: workload-a
      # Cilium Multi-Pool IPAM の複数プール CIDR も任意本数登録可 (空配列・/0 禁止)
      allowedClusterCIDRs: ["10.241.0.0/16", "10.245.0.0/16", "fd00:241::/48"]
      maxConntrackPerCluster: 262144   # ctnetlink 非同期計上またはロックレスレート制限 (ct count スピンロック禁止)
      authMethods:                     # 各エントリは独立 RootCertStore で厳格ピニング (フラット統合厳禁)
        - authMode: KubernetesPKI
          trustBundleRef: workload-a-pki
          allowedDNSSANPatterns: ["*.nodes.workload-a.corp"]  # 単一 DNS SAN + RFC 6125 単一ラベルのみ (CN 禁止)
    - clusterName: workload-c          # 例: SPIFFE Opt-In 済みクラスタ (v0.2+)
      allowedClusterCIDRs: ["10.242.0.0/16", "fd00:242::/48"]
      maxConntrackPerCluster: 262144
      authMethods:
        - authMode: Spiffe
          trustDomain: workload-c.corp
          trustBundleRef: workload-c-spiffe-bundle
          spiffeIDPrefix: "spiffe://workload-c.corp/node/"
          serviceAccountSuffix: "/sa/mado-router"
  deniedDestinationCIDRs:              # IPv4/IPv6 特殊網 (::ffff:0:0/96 含) + GW eth0 CIDR + net1 BGP ピア IP を自動内蔵拒否
    - "10.0.0.0/8"
```

---

## 2. `EgressNodeConfig`（Workload クラスタ・Cluster-scoped シングルトン）

`mado-router` DaemonSet はクラスタ単一のため、クライアント証明書プロバイダ設定を `EgressBackend` から分離して一元管理する。

```yaml
apiVersion: mado.terassyi.net/v1alpha1
kind: EgressNodeConfig
metadata:
  name: default
spec:
  clusterName: workload-a
  clientIdentity:
    provider: KubernetesPKI            # 既定: KubernetesPKI | Opt-In: SpiffeWorkloadAPI (v0.2+)
    kubernetesPKI:
      mode: PodCertificateRequest      # PodCertificateRequest (K8s 1.37 GA・kubelet鍵生成; ADR 0009) | CertManagerCSI
      signerName: mado.terassyi.net/node-client
      dnsSANDomain: nodes.workload-a.corp  # <node-name>.nodes.workload-a.corp を 1 本のみ発行
    spiffeWorkloadAPI:
      socketPath: /run/spire/sockets/agent.sock
      svidHint: mado-router
  ephemeralCacheOnly: false            # false: 専用 /var/lib/mado-router-cache (0700, 秘密鍵禁止) | true: emptyDir(Memory) 限定
```

---

## 3. `EgressBackend`（Workload クラスタ・Cluster-scoped）

```yaml
apiVersion: mado.terassyi.net/v1alpha1
kind: EgressBackend
metadata:
  name: prod-internet
spec:
  connectionActivation: OnDemand       # OnDemand (既定: マッチPod>=1時のみ接続, idleTTL=5m) | Always
  quicControl:
    keepAliveIntervalSeconds: 1
    deadTimeoutSeconds: 4
  encryptedConnsPerGateway: 1          # 1..4 (高帯域ノード向け並列 QUIC 接続数; 既定 1)
  sharding:
    algorithm: HRW                     # FNV-1a + SplitMix64
    reconnectJitterSeconds: 5          # 障害フェイルオーバー用 (定期ローテは TTL 40-60% 広域ジッターで分離)
    probeCoveragePercent: 90
    failoverToBackupShard: true
  allowedNamespaces:                   # 既定: from: None
    from: Selector
    names: ["payments"]
    selector:
      matchLabels: { egress-tier: prod }
  egressPolicy:                        # 管理者強制上限 (EgressRoute は厳格化のみ許可)
    allowedCIDRs: ["0.0.0.0/0", "::/0"]
    deniedCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
    allowedProtocols: ["TCP", "UDP", "ICMP", "ICMPv6"]
    allowedPorts:
      - { protocol: TCP, portRange: "80-443" }
      - { protocol: UDP, port: 443 }
    deniedPorts:
      - { protocol: UDP, port: 53 }
      - { protocol: TCP, port: 53 }
    quotas:
      newFlowsPerSecPerPod: 200
  backends:                            # DC / Zone ローカル優先は明示的 ClusterProfile + priority で構成
    - name: dc-a-zone1-primary
      priority: 10
      discovery:
        clusterProfileRef:
          name: gw-dca                 # multicluster.x-k8s.io/v1alpha1 ClusterProfile (同一クラスタ時は省略可)
          namespace: mado-system
        endpointMode: PodIP            # PodIP (EndpointSlice 直接) | LoadBalancerVIP (Service.status.loadBalancer)
        gatewayNamespace: mado-system
        shardServices:
          - { name: mado-gw-internet-s0, port: 4433 }
          - { name: mado-gw-internet-s1, port: 4433 }
          - { name: mado-gw-internet-s2, port: 4433 }
          - { name: mado-gw-internet-s3, port: 4433 }
      tls:
        serverName: mado-gw-internet.mado-system.svc.local
        acceptedServerVerifiers:       # 無停止移行時は最大 2 件並記可 (独立 RootCertStore 必須)
          - mode: KubernetesPKI
            clusterTrustBundleRef: { name: "mado.terassyi.net:gw-dca" }
            # または clusterProfileRef 経由のリモート ClusterTrustBundle 指定可
          # - mode: Spiffe
          #   expectedServerSPIFFEID: "spiffe://gw-dca.corp/ns/mado-system/sa/mado-gateway"
    - name: dc-b-dr
      priority: 20
      drMode: ControllerCanaryCold
      reconnectJitterSeconds: 15
      discovery:
        clusterProfileRef: { name: gw-dcb, namespace: mado-system }
        endpointMode: LoadBalancerVIP
        gatewayNamespace: mado-system
        shardServices:
          - { name: mado-gw-dr-s0, port: 4433 }
          - { name: mado-gw-dr-s1, port: 4433 }
```

---

## 4. `EgressRoute` & `EgressRouterConfig` & Admission Policy（CEL）不変条件

### 4.1 `EgressRoute`（Workload クラスタ・Namespace-scoped）
- `EgressBackend.spec.egressPolicy` の範囲外要求は `Accepted=False (Reason: PolicyViolation)` ＋コンパイル時 `POOL_BLACKHOLE`。
- Status Condition に `NetworkPolicyBypassed=True`（Reason: `DedicatedEgressInterface`）を常時明示。

### 4.2 `EgressRouterConfig`（Workload クラスタ・`mado-system` Namespace・Controller 自動生成）
- `mado-controller (workload)` が `EgressBackend` ごとに 1 オブジェクト生成（デバウンス 1s、数 KB）。
- `mado-router` が Watch する唯一の実行設定 CRD であり、以下を解決済みで保持する：
  - `policyGeneration`: ポリシー実質変更時のみ単調増加（`cfg.policy_gen++` のトリガ；エンドポイント変化のみでは上げない）
  - 実行パラメータ（`encryptedConnsPerGateway`, `quicControl` 等）
  - `policyGroups[]`: `(id, namespace, podSelector)` → 検証済み許可/拒否 CIDR・プロトコル・ポート・`newFlowsPerSecPerPod`（解決済み Pod IP は含めない）
  - `backends[]`: `ClusterProfile` から解決済みのシャード別エンドポイント一覧（`{ address, port, kind: PodIP|LoadBalancerVIP, ready, terminating }`）および解決済み Gateway CA（`caBundlePEM`）
- `.status` には宣言的判定のみ記録し、動的件数は Prometheus メトリクス専用とする。

### 4.3 CRD CEL / `ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy` 必須ルール（Webhook サーバゼロ）
1. `hostNetwork: true` の Pod、`kube-system`、CNI Namespace、`mado-system` へのアタッチを `ValidatingAdmissionPolicy`（CEL）と `mado-node-agent` 実行時の二重で拒否。
2. `auditLog.source == CtNetlinkDestroy` かつ `onBufferFull == FailClosed` の矛盾組み合わせを `EgressGateway` CRD CEL で拒否。
3. `allowedClients[].authMethods[]` 内の重複 `trustDomain` / 重複パターン、および `allowedClusterCIDRs` の空配列・`/0` CIDR を `EgressGateway` CRD CEL（`cidr()` 標準関数）で拒否。
4. `returnFlowTable.tcpMaxEntries < nat.conntrack.maxEntries`（3 層タイムアウト／容量不変条件違反）を `EgressGateway` CRD CEL で拒否。
5. `spiffeBundleEndpoint.url` の非 `https://`・リンクローカル/メタデータ IP（SSRF）・TLS 信頼ピン欠落を CRD CEL（`url()` / `ip()` / `cidr()`）で拒否（DNS Rebinding は実行時クライアントの解決 IP 検証で防御）。
6. `EgressNodeConfig` のシングルトン違反（`metadata.name == 'default'` 強制）を `ValidatingAdmissionPolicy` / CRD CEL で、`StaticPartner` での不正更新戦略を CRD CEL で拒否。
7. Opt-In `MutatingAdmissionPolicy`（K8s 1.36 GA・Worker ノードに直接インターネット抜去経路が残る例外環境のみ）: 対象 Namespace 限定（`kube-system` / `mado-system` 除外、`failurePolicy: Fail`・`kube-apiserver` インプロセス実行）で超軽量 `initContainer` を注入し 1st-Packet Fail-Close を保証。
