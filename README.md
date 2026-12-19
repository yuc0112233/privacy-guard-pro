# Privacy Guard Pro 隱私盾 PWA 0.2.5

## 目前功能
- 本機瀏覽器環境檢查：HTTPS、Do Not Track、本站 Cookie 與 Local Storage 可見數量。
- 使用者主動查詢公開 IP，主要服務 ipify，備援 ipwho.is。
- 網址結構風險分析：HTTPS、IDN/Punycode、IP 網域、憑證欄位、可疑字詞、非預設連接埠等線索。
- PhishTank 已驗證且仍在線釣魚網址清單：由 GitHub Actions 每小時更新，PWA 在本機比對完整網址，不會逐筆傳送使用者輸入的網址。
- 個人自訂網域封鎖提醒清單（僅在本工具內比對，不會封鎖瀏覽器流量）。
- 最近 30 筆本機分析紀錄及 JSON 匯出。
- 清除本工具網域可由 JavaScript 存取的資料。
- Service Worker 僅快取明確列入白名單的靜態資源，並拒絕快取 `no-store`、`no-cache`、`private` 或 `Vary: *` 回應。
- 內容安全政策：禁止 inline JavaScript/CSS、物件、框架及表單送出；Referrer 設為 no-referrer。GitHub Pages 的 meta CSP 無法設定所有 HTTP response headers，仍有平台限制。
- GitHub Actions 自動化語法、回歸、plist 檢查及無簽署 iOS Simulator 編譯。


## 啟用釣魚網址資料庫（免費）

首次啟用前，先到 GitHub 專案 Settings → Pages → Build and deployment，把 Source 設為 **GitHub Actions**。更新工作流程會以 Pages artifact 部署最新網站與資料庫；若仍選 Deploy from a branch，GitHub Actions 使用的 GITHUB_TOKEN 推送不會觸發分支型 Pages 建置。官方說明：[GitHub Pages 發佈來源](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-a-github-pages-site)。

1. 到 [PhishTank](https://phishtank.org/) 建立帳號，並在 Developer / Manage Applications 申請免費 application key。
2. 在 GitHub 開啟本專案的 Settings → Secrets and variables → Actions → New repository secret。
3. Secret 名稱填入 `PHISHTANK_API_KEY`，值貼上 PhishTank application key。不要把金鑰貼到程式碼、公開 Issue 或聊天訊息。
4. 到 Actions → Update phishing threat feed → Run workflow，手動執行首次更新。之後工作流程每小時檢查資料更新。
5. 首次成功更新後，PWA 會從同一個 GitHub Pages 網域下載資料檔，並在裝置本機比對網址。使用者輸入的網址不會送往 PhishTank。

若尚未設定 Secret，或資料庫下載失敗，畫面會明確顯示資料庫不可用，不會把「沒有資料」冒充成「安全」。PhishTank 官方說明資料每小時更新，並提供 JSON/BZip2 格式及 application key。請遵守其服務條款與使用政策。

## 重要限制
這是 PWA，不是原生 iOS 防毒或系統級防火牆。網址風險分數是本機啟發式線索；PhishTank 清單只涵蓋已驗證且仍在線的釣魚網址，可能漏掉新威脅或其他類型惡意網站，不可據此保證安全。自訂封鎖清單只提供本工具內的警示，不會攔截 Safari 或其他 App 的連線。PWA 無法讀取其他 App 資料、其他網站 Cookie、Safari 系統設定或全裝置網路流量。IP 查詢按鈕會將使用者的連線 IP 傳送給所選第三方服務。

## 原生 iOS 完整版路線
1. Safari Content Blocker：以原生 iOS App 與 Content Blocker Extension 提供 Safari 內容阻擋規則。
2. DNS 防護：以 Network Extension DNS Settings（DoH/DoT）為優先，DNS Proxy 作為後續進階方案；需確認 entitlement、使用者授權及審核要求。
3. 威脅情報：建立可信賴的惡意網域來源、更新機制、誤判回報與隱私政策。
4. 防護事件：本機紀錄、白名單、黑名單、規則版本與可撤銷設定。
5. 測試與發布：真機測試、隱私/安全審查、TestFlight 與 App Store 發布。

## 開發限制與費用
目前先以 GitHub Pages 與 GitHub Actions 免費額度進行開發，不接入需付費 API 或付費後端。原生 iOS App 與 Safari Content Blocker 已可透過 GitHub-hosted macOS runner 進行 Simulator 編譯，不需要本機 Mac；真機簽署、安裝及 Safari 實際攔截仍未驗收。DNS Settings 程式與 entitlement 範例已隔離在 OptionalDNS，不納入免費 App target，待 Apple 核准相應 entitlement 後再評估。Apple Developer Program 付費會員是否必要，依後續簽署、TestFlight、App Store 發布與受限能力需求再確認；不在未確認前要求付費。
