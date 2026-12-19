# Privacy Guard Pro DNS 防護技術決策

## 技術選項
Apple Network Extension 提供 DNS Settings（DoH/DoT）與 DNS Proxy 等 API。它們不是一般 PWA 可以使用的功能，必須符合相應 entitlement、簽署及 Apple 核准條件。DNS Settings 本身也不提供惡意網域信譽資料庫，仍須選擇可信的過濾解析服務。

## 選配程式參考，未納入免費 App target
- `OptionalDNS/DNSProtectionController.swift`：DNS Settings 安裝、狀態查詢與移除的程式原型。
- `OptionalDNS/PrivacyGuardPro.entitlements.example`：`dns-settings` entitlement 範例。
- 原型預設指向 Cloudflare malware-only DoH endpoint。這會把 DNS 查詢交給第三方服務，正式整合前必須審查其隱私政策、資料流向、失效策略、IPv4/IPv6、VPN 衝突及網路切換行為。
- 原始碼目前不編入免費原生 App target，也不顯示啟用按鈕。不可把它視為已可用的裝置級防護。

## 免費優先決策
1. 不在 PWA 內模擬系統級 DNS 攔截。
2. 免費原生 App 先完成 Safari Content Blocker；DNS Settings 暫列為選配技術研究。
3. 未確認 Apple entitlement 核准及簽署成功前，不啟用、不部署，也不宣稱系統級 DNS 防護已完成。
4. 不建立付費後端或使用付費威脅情報 API 作為免費版本前提。

## 未來 DNS 驗收條件
1. 使用者可清楚啟用、停用及移除設定。
2. Wi-Fi、行動網路、IPv4、IPv6、VPN、iCloud Private Relay 及 DoH/DoT 情境均需測試。
3. DNS 服務失效時的 fail-open / fail-closed 行為必須明確，避免無提示地中斷上網。
4. 最小化 DNS 查詢資料，不記錄不必要的完整瀏覽歷史。
5. 具備端點變更、憑證輪替、回滾與故障復原流程。

## 狀態
<escape>DNS Settings 尚未列入免費 App 的可交付功能。需待 Apple entitlement 與真機簽署條件確認後，才可重新開啟整合評估。</escape>
