# Privacy Guard Pro 原生 iOS 防護開發藍圖

## 目前原生程式骨架
- SafariContentBlocker/ActionRequestHandler.swift：Extension 請求規則時回傳 JSON 附件，缺少資源時明確回報錯誤。
- SafariContentBlocker/Info.plist.example：Safari Content Blocker Extension 必要的 Extension Point 與 Principal Class 設定。
- SafariContentBlocker/blocker-list.json：保守追蹤網域規則原型，需加入 Extension target 的 Copy Bundle Resources。
- App/ContentBlockerController.swift：查詢 Safari Content Blocker 狀態及要求重新載入規則。
- Extension Bundle ID 由主 App Bundle ID 加上 .SafariContentBlocker 推導，避免兩份設定值不一致。
- DNS/README.md：DNS Settings 與 DNS Proxy 的技術選型及驗收條件。

## Xcode 專案整合步驟（尚未編譯）
1. 在 Xcode 建立 iOS App target。
2. 新增 Content Blocker Extension target，使用 Safari Content Blocker Extension 模板。
3. 將 ActionRequestHandler.swift 加入 Extension target，並確認 Principal Class 名稱一致。
4. 將 blocker-list.json 加入 Extension target 的 Copy Bundle Resources，資源檔名需為 blocker-list.json。
5. 使用 Info.plist.example 中的 NSExtension 設定，並確認 extension bundle identifier。
6. 在主 App Info.plist 設定 PrivacyGuardContentBlockerBundleIdentifier，值必須與 Extension 的 PRODUCT_BUNDLE_IDENTIFIER 完全一致。
7. 將 ContentBlockerController.swift 加入主 App target。
8. 編譯後先查詢 Extension 狀態，再呼叫 reload；在 iPhone 設定/Safari 啟用內容阻擋器並測試。
9. 測試網站相容性、誤封、停用、規則更新及錯誤復原。

## 規則安全
目前 blocker-list.json 只封鎖少數已知追蹤服務網域，不是完整惡意網站資料庫。阻擋規則可能破壞網站登入、付款或影片播放；正式版必須提供停用/例外機制，並持續檢查規則來源、誤判率和更新時間。

## DNS 技術路線
優先評估 DNS Settings（DoH/DoT）與可信的過濾解析服務；DNS Proxy 是另一條需要更高整合度的路線。兩者都必須確認 Network Extension entitlement、使用者授權與 Apple 審核條件。細節見 DNS/README.md。

## 目前不能宣稱已完成的部分
目前可完成原生程式骨架與靜態檢查，但沒有 Mac/Xcode，無法編譯 Apple 平台 SDK、簽署 App/Extension、安裝到 iPhone 或驗證 Safari 真實攔截。這些關卡保持未驗收狀態，不能以 JSON 通過測試代替真機驗收。
