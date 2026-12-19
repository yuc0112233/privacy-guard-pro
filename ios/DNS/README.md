# Privacy Guard Pro DNS 防護技術決策

## 優先評估：DNS Settings（DNS-over-HTTPS / DNS-over-TLS）
Apple 提供 Network Extension DNS Settings API，可管理使用內建加密 DNS 協定的系統 DNS 設定。使用者必須明確啟用設定。這個模式本身不提供惡意網域資料庫；必須選擇具備可信過濾政策的 DNS 解析服務，並向使用者揭露解析服務提供者、日誌政策及資料流向。

## 第二選項：DNS Proxy
DNS Proxy Provider 可負責裝置上的 DNS 查詢，並可轉送至 DoH/DoT 或自訂解析服務。這需要 DNS Proxy provider extension、Network Extension capability/entitlement、使用者授權及 Apple 審核/簽署條件。不可假設一般 PWA 或普通 App 可直接攔截全裝置 DNS。

## 本專案決策
- 不在 PWA 內模擬系統級 DNS 攔截。
- 不硬編碼未經審查的 DNS 服務或將使用者 DNS 流量送往未披露的第三方。
- 先完成威脅模型、隱私揭露、失效安全策略（DNS 服務中斷時是 fail-open 還是 fail-closed）、IPv4/IPv6、Wi-Fi/行動網路切換及 VPN 衝突測試。
- 等確認可用 entitlement 與可信解析服務後，才實作原生設定流程。
- 不部署自建後端、不使用付費 API 作為免費優先版本的前提。

## 必要驗收案例
1. 使用者可清楚啟用、停用及移除 DNS 設定。
2. Wi-Fi、行動網路、IPv4、IPv6、VPN、私人轉送及 DoH/DoT 情境均需測試。
3. DNS 失效時行為與風險需清楚呈現，不能造成使用者無法上網而不知原因。
4. 不記錄完整瀏覽歷史；最小化必要 DNS 查詢資料。
5. 有服務端點變更、憑證輪替、回滾及故障復原流程。

## Apple 技術參考
- DNS Settings：NEDNSSettingsManager 與 DoH/DoT 設定。
- DNS Proxy Provider：NEDNSProxyProvider。
- Network Extensions entitlement：需核對 dns-settings 或 dns-proxy 等能力的適用性及核准狀態。
