# Privacy Guard Pro 品質關卡與威脅模型

## 驗收原則
- 所有程式碼變更需通過 GitHub Actions 的語法與回歸測試。
- 測試成功只代表自動化測試通過，不等同 iOS Safari 真機阻擋已驗收。
- URL 風險分析是啟發式提示，不是惡意網址判定；分數不是機率。
- 自訂封鎖清單僅在 PWA 內比對，並不會攔截瀏覽器網路流量。
- 公開 IP 查詢只有使用者主動點擊才會向外部服務請求。

## 已知威脅與控制
| 威脅 | 控制 | 尚存限制 |
|---|---|---|
| 網址偽裝/混淆 | URL parser、IDN 線索、帳密欄位、IP 網域、非預設連接埠 | 無即時威脅情報，仍可能漏判/誤判 |
| 儲存空間不可用 | try/catch、失敗提示 | 私密瀏覽模式/瀏覽器策略可能拒絕儲存 |
| 離線載入 | Service Worker 僅快取固定靜態白名單，拒絕 no-store/no-cache/private/Vary:* 回應 | 首次載入仍需網路；第三方 IP 查詢離線不可用；GitHub Pages 無法提供完整自訂安全回應標頭 |
| 惡意/錯誤規則 | JSON schema regression tests | 規則清單仍需人工審核與真機相容測試 |
| 誤封追蹤端點 | 保守規則集、可停用的原生擴充設計 | 本 PWA 不會執行這些 Safari blocker 規則 |

## 發布前必測
1. iOS Safari 全新安裝、既有安裝升級、Service Worker 更新。
2. 離線冷啟動、離線重新整理、恢復網路後更新。
3. 內容阻擋器開啟/關閉、白名單、常見網站相容性與誤封回報。
4. DNS 防護啟用/停用、VPN 衝突、Wi-Fi/行動網路切換、IPv4/IPv6、DNS over HTTPS 情境。
5. 不上傳完整瀏覽歷史；如需威脅查詢，先做資料最小化並清楚告知。
6. 所有規則來源需有授權、更新日期、版本、校驗與回滾機制。

## 免費優先路線
先以 GitHub Actions 免費額度跑 Node.js 測試，使用公開規格與本機規則測試；不接入需付費 API，不建立付費雲端後端。原生 iOS 編譯仍需 macOS/Xcode；在沒有 Mac 的情況下列為阻塞，不以線上不明簽署服務繞過。

## 0.2.4 安全修正
- Service Worker 不再快取任意同源 GET，只處理固定靜態資源及首頁導覽；安裝預快取也逐項經過同一政策檢查，不使用會繞過政策的 Cache.addAll。
- 快取寫入排除 Cache-Control 的 no-store、no-cache、private，以及 Vary: *。
- CSP 增加 worker-src、frame-src、object-src、base-uri、form-action 限制，並啟用 upgrade-insecure-requests。
- Referrer Policy 設為 no-referrer，避免把頁面來源資訊附帶傳給外部服務。
- Safari 預設追蹤規則移除 Google Tag Manager，並縮窄至 script、image、raw、ping、fetch、websocket、other，降低封鎖網站必要樣式、字型及媒體的風險。
- 注意：meta CSP 不能取代 HTTP response headers；GitHub Pages 上無法由此專案自行設定完整 HSTS、frame-ancestors、Permissions-Policy 等伺服器標頭。
