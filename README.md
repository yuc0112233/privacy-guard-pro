# Privacy Guard Pro 隱私盾 PWA 0.1.0

## 功能
- 本機瀏覽器隱私概況：HTTPS、Do Not Track、目前網域可讀取的 Cookie 與 Local Storage 數量。
- 使用者主動按下才查詢公開 IP（第三方服務 ipify）。
- 網域文字線索檢查（內建關鍵字提示，不連線掃描、不做安全背書）。
- 清除本工具目前網域可存取的 Cookie 與 Local Storage。
- iPhone 安全設定核對清單。
- Service Worker 快取，部署至 HTTPS 後可離線開啟已快取頁面。

## 免費部署到 GitHub Pages
1. 將本資料夾內的所有檔案上傳到 repository 根目錄。
2. 到 repository 的 Settings → Pages。
3. 在 Build and deployment 選 `Deploy from a branch`，Branch 選 `main`、資料夾選 `/(root)`，按 Save。
4. 等待 GitHub Pages 顯示網址。網址通常為 `https://你的帳號.github.io/privacy-guard-pro/`。
5. 用 iPhone 的 Safari 開啟網址，按分享 → 加入主畫面。

## 重要限制
這是 PWA，不是原生 iOS 防毒軟體。受 iOS 與瀏覽器同源安全模型限制，不能攔截其他 App 流量、掃描整台 iPhone、讀取其他網站的 Cookie/Local Storage、讀取 Safari 隱私設定或背景監控全裝置。清除功能僅能處理本工具網域可由 JavaScript 存取的資料；HttpOnly Cookie 不可由 JavaScript 清除。網域檢查只是關鍵字提示，不是信譽資料庫或惡意程式掃描器。

## 隱私
除了使用者主動按下「查詢公開 IP」外，程式不會向 IP 查詢服務送出請求。沒有帳號、追蹤分析或廣告程式碼。勾選清單不會傳送或永久保存。
