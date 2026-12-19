# Privacy Guard Pro 原生 iOS 防護開發藍圖

## 目標架構

- 主 App：設定、狀態、白名單/黑名單管理、規則更新、隱私說明。
- Safari Content Blocker Extension：將編譯後的 JSON 規則交給 Safari，由 iOS/Safari 執行阻擋。
- DNS 防護（後續獨立里程碑）：先評估 Network Extension 的 DNS Proxy 或 Packet Tunnel。必須確認 Apple entitlement、使用者授權、部署方式及審核要求，不能假設一般 App 可任意攔截全裝置流量。
- 威脅情報服務：只在確定資料來源、授權、更新頻率、誤判處理和隱私政策後接入。不得把本機字串比對稱作即時威脅情報。

## Safari Content Blocker

本資料夾的 blocker-list.json 是規則原型，供未來原生 Safari Content Blocker Extension 編譯/載入。它不是 PWA 可直接啟用的攔截器。規則採保守示例，可能造成網站功能受影響；必須在測試網站及真機上驗證，並提供停用/白名單方式。

原生 Xcode 專案的必要步驟（需要 Mac/Xcode）：
1. 建立 iOS App target 與 Content Blocker Extension target。
2. 將規則 JSON 加入 Extension target，設定正確 Target Membership。
3. 由 Extension 的 NSExtensionRequestHandling 讀取規則並回傳給 Safari。
4. App 透過 SFContentBlockerManager.reloadContentBlocker(withIdentifier:) 要求 Safari 重新載入規則。
5. 在 iPhone 設定與 Safari 中啟用內容阻擋器，測試阻擋、誤判、更新與停用。
6. 加入規則版本、簽章/完整性驗證、回滾及隱私政策。

## 目前無法在本環境完成的項目

目前只有 GitHub Pages 與 iPhone，沒有 Mac/Xcode。因此可以完成規格、規則原型、測試案例和 PWA，但不能在此產生可安裝的原生 iOS App/Extension、簽署 IPA 或實際啟用 Safari 系統級攔截。這些步驟需要 Mac/Xcode 與真機驗收。Apple Developer Program 付費會員是否必要，依後續測試/發佈方式再確認；在確定前不要求付費。
