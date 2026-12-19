# Privacy Guard Pro 原生 iOS 防護開發藍圖

## 免費版原生程式骨架
- App/PrivacyGuardProApp.swift：SwiftUI 主程式，提供 Safari Content Blocker 狀態查詢與規則重新載入。
- App/ContentBlockerController.swift：透過 SFContentBlockerManager 查詢狀態及要求 Safari 重新載入規則。
- SafariContentBlocker/ActionRequestHandler.swift：Extension 回傳 JSON 規則附件，缺少資源時明確回報錯誤。
- SafariContentBlocker/Info.plist：Safari Content Blocker Extension 的 Extension Point 與 Principal Class。
- SafariContentBlocker/blocker-list.json：保守追蹤網域規則原型，已加入 Extension target 的 Copy Bundle Resources。
- Extension Bundle ID 必須等於主 App Bundle ID 加上 .SafariContentBlocker；目前 XcodeGen 設定已保持一致。
- project.yml：XcodeGen 專案規格，定義 App 與 Extension targets、Bundle IDs 和嵌入關係。

## 雲端建置與自動驗收
GitHub Actions 使用標準 macOS runner、Xcode 與 XcodeGen，在沒有本機 Mac 的情況下編譯 iOS Simulator App 和 Extension，並以 CODE_SIGNING_ALLOWED=NO 避免簽署需求。建置後另行檢查 Extension 是否嵌入 App、Bundle ID 是否相符，以及 blocker-list.json 是否真的進入 Extension bundle。此流程使用公開 GitHub 儲存庫的標準 runner，不需要付費 runner。

## 原生整合步驟
1. 目前 project.yml 使用 com.yuc0112233.privacyguardpro 作為範例 Bundle ID；正式發佈前需確認並固定產品識別碼。
2. 在 Mac/Xcode 或 GitHub-hosted macOS runner 執行 xcodegen generate --spec project.yml。
3. 確認 App target 與 Safari Content Blocker Extension target 均存在。
4. 確認 blocker-list.json 位於 Extension 的 Copy Bundle Resources。
5. 確認 Extension Bundle ID 為主 App Bundle ID 加上 .SafariContentBlocker。
6. 在 iPhone 上簽署安裝後，先查詢 Extension 狀態，再要求 Safari 重新載入規則。
7. 到 iPhone 設定/Safari 啟用內容阻擋器，測試真實網站阻擋、誤封、停用及規則更新。

## 規則安全
目前 blocker-list.json 只封鎖少數已知追蹤服務網域，不是完整惡意網站資料庫。阻擋規則可能破壞網站登入、付款或影片播放；正式版必須提供停用/例外機制，並持續檢查規則來源、誤判率和更新時間。

## DNS 後續方案
DNS Settings 程式與 dns-settings entitlement 範例已移至 OptionalDNS，不會編入免費版 App。待確認 Apple entitlement 核准、簽署條件、第三方 DNS 服務政策與使用者同意流程後，再決定是否整合。不得把這個選配參考碼宣稱為目前已啟用的 DNS 防護。

## 尚未通過的真機關卡
目前 GitHub-hosted Simulator build 可驗證 Swift 編譯、target 整合與資源打包；它不能代替真機簽署安裝、Safari 設定啟用、網站相容性、誤封、iOS 版本差異及網路切換測試。這些狀態在 iPhone 真機驗收前保持未完成。
