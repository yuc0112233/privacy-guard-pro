# Privacy Guard Pro 隱私盾 PWA 0.3.1

## 目前功能
- 本機瀏覽器環境檢查：HTTPS、Do Not Track、本站 Cookie 與 Local Storage 可見數量。
- 使用者主動查詢公開 IP，主要服務 ipify，備援 ipwho.is。
- 網址結構風險分析：HTTPS、IDN/Punycode、IP 網域、憑證欄位、可疑字詞、非預設連接埠等線索。
- **警政署 165 官方遭停止解析涉詐網站資料集（資料集 ID：176455）**：GitHub Actions 每日檢查官方詮釋資料，動態取得當前 CSV 下載網址，驗證後產生本機比對清單。
- 個人自訂網域封鎖提醒清單（僅在本工具內比對，不會封鎖瀏覽器流量）。
- 最近 30 筆本機分析紀錄及 JSON 匯出。
- Service Worker 僅快取明確列入白名單的靜態資源，不快取動態威脅資料庫。
- CSP、Referrer Policy、GitHub Actions 最小權限與不可變 Action SHA 固定。

## 165 官方資料庫來源
- 資料集：[165反詐騙諮詢專線_遭停止解析涉詐網站](https://data.gov.tw/dataset/176455)
- 提供機關：內政部警政署。
- 資料集內容：依《詐欺犯罪危害防制條例》第 42 條停止解析之涉詐網站資訊。
- 授權：政府資料開放授權條款第 1 版，免費。
- 更新頻率：官方標示每月；實際資料更新可能不規則。
- 本專案不要求 PhishTank 帳戶、不需要 API Key，也不需要使用者提供任何密碼或金鑰。

## 首次部署
GitHub 專案 Settings → Pages → Build and deployment，Source 請設為 **GitHub Actions**。自動化工作流程會透過 Pages artifact 部署網站與資料庫。若仍選 Deploy from a branch，artifact 部署流程可能無法完成。官方說明：[GitHub Pages 發佈來源](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-a-github-pages-site)。

1. 到 Actions → Update Taiwan 165 scam-domain feed → Run workflow，手動執行首次更新。
2. 工作流程先查詢官方資料集詮釋資料，動態解析目前 CSV 下載網址，再驗證欄位、大小、筆數及網域格式。
3. 成功後會更新 threat-feed.json，並透過 GitHub Pages artifact 部署新版網站。
4. 後續每日自動檢查；資料集本身依警政署更新頻率而定，並非每日新增。

若來源格式改變、下載失敗、CSV 欄位不符或解析後沒有有效網域，工作流程會失敗並保留上一份資料，不會以空資料覆蓋可用清單。

## 重要判讀限制
**命中**代表網址網域符合警政署 165 公開資料中已遭停止解析的涉詐網域，應立即停止訪問並透過官方管道查證。

**未命中不代表安全。** 這份資料不是全球釣魚網址資料庫，也不是即時全網威脅情報；只涵蓋警政署已公開列管的特定涉詐網域。新出現的釣魚網站、境外網站、短網址跳轉及其他惡意網域可能未被收錄。工具會將輸入網址留在本機比對，不會逐筆傳給資料來源。

這是 PWA，不是原生 iOS 防毒或系統級防火牆。它不能攔截其他 App 流量、掃描整台 iPhone、讀取其他網站 Cookie 或監控所有連線。Safari 內容阻擋與系統級 DNS/VPN 防護需另行開發原生元件及取得相應權限。IP 查詢按鈕會將使用者的連線 IP 傳送給所選第三方服務。

## 網站回應標頭與部署限制
- 已新增根目錄 `_headers`，供 Cloudflare Pages 部署時設定 CSP（含 `frame-ancestors 'none'`）、HSTS、X-Frame-Options、X-Content-Type-Options、Permissions Policy、COOP/CORP，以及 HTML／Service Worker／165 資料庫的快取政策。
- **目前正式網址仍是 GitHub Pages。GitHub Pages 不會套用這份 `_headers` 檔案**，因此它目前只是已準備好的遷移設定，不能把上述 HTTP 標頭說成已在正式站生效。
- 尚未連接 Cloudflare 帳戶，也未切換正式流量。只有完成 Cloudflare Pages 部署後，才會重新用 `curl` 與 OWASP ZAP 驗證實際回應標頭。COEP 未強制設定，因目前應用不需要跨來源隔離；避免不必要的相容性風險。
- GitHub Pages 回傳的 `Access-Control-Allow-Origin: *` 是對公開靜態檔案的主機層設定。現有網站沒有登入、使用者私有 API 或跨來源敏感資料；這項掃描警報不能直接等同於私人資料外洩，但在可控制標頭的主機上仍應移除不必要的 CORS 標頭。

## 原生 iOS 開發狀態與後續路線
- 目前已建立原生 iOS 主 App 與 Safari Content Blocker Extension 專案，並在 GitHub-hosted macOS runner 完成 Simulator 編譯、擴充功能封裝檢查及模擬器啟動測試。這不等於已在實體 iPhone 驗證 Safari 實際攔截效果。
- Safari Content Blocker 目前使用專案內的靜態規則清單；165 官方 105k 級網域資料尚未整合至 Safari 擴充功能，不能宣稱 Safari 已涵蓋該資料庫。
- Optional DNS controller 目前是獨立編譯目標，尚未整合到主 App 操作流程，也未完成 entitlement、使用者授權、實機安裝與 DNS 流量驗證；目前不可宣稱系統級 DNS 防護已啟用。

## 後續原生 iOS 完整版路線
1. Safari Content Blocker：以原生 iOS App 與 Content Blocker Extension 提供 Safari 內容阻擋規則，並在實體 iPhone 驗證攔截及誤判。
2. DNS 防護：整合 Network Extension DNS Settings（DoH/DoT），先確認 entitlement、使用者授權、Apple 審核要求及實機行為。
3. 威脅情報：持續驗證政府來源、更新機制、誤判回報與隱私政策。
4. 防護事件：本機紀錄、白名單、黑名單、規則版本與可撤銷設定。
5. 測試與發布：真機測試、隱私/安全審查、TestFlight 與 App Store 發布。

## 開發限制與費用
目前先以 GitHub Pages 與 GitHub Actions 免費額度進行開發，不接入需付費 API 或付費後端。原生 iOS App 與 Safari Content Blocker 可透過 GitHub-hosted macOS runner 進行 Simulator 編譯，不需要本機 Mac；真機簽署、安裝及 Safari 實際攔截仍未驗收。Apple Developer Program 付費會員是否必要，依後續簽署、TestFlight、App Store 發布與受限能力需求再確認；不在未確認前要求付費。
