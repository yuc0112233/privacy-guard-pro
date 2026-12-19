import SwiftUI

@main
struct PrivacyGuardProApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

private struct ContentView: View {
    @State private var statusText = "尚未檢查 Safari 內容阻擋器狀態"
    @State private var isWorking = false
    @State private var dnsStatusText = "DNS 防護尚未設定"

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 18) {
                Text("Privacy Guard Pro")
                    .font(.largeTitle.bold())
                Text("Safari 追蹤內容阻擋器")
                    .font(.headline)
                Text(statusText)
                    .font(.body)
                    .textSelection(.enabled)
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))

                Button("檢查 Safari 防護狀態") {
                    checkState()
                }
                .buttonStyle(.borderedProminent)
                .disabled(isWorking)

                Button("重新載入防護規則") {
                    reloadRules()
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)

                Divider()
                Text("DNS 惡意網域防護")
                    .font(.headline)
                Text(dnsStatusText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button("安裝 Cloudflare 惡意網域 DNS 設定") {
                    installDNS()
                }
                .buttonStyle(.borderedProminent)
                .disabled(isWorking)
                Button("檢查 DNS 設定狀態") {
                    checkDNS()
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)
                Button("移除 Privacy Guard Pro DNS 設定", role: .destructive) {
                    removeDNS()
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)

                Text("DNS 防護會把裝置 DNS 查詢交給 Cloudflare 1.1.1.1 for Families 的惡意網域過濾服務。只在你主動安裝後才建立設定；仍須到 iOS 設定中手動啟用。服務會處理 DNS 查詢資料，且無法攔截所有威脅。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if let privacyURL = URL(string: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/") {
                    Link("閱讀 Cloudflare 1.1.1.1 DNS 隱私承諾", destination: privacyURL)
                        .font(.footnote)
                }

                Text("Safari 內容阻擋器也必須到 iPhone 設定中手動啟用。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding()
            .navigationTitle("隱私盾")
        }
    }

    private func checkState() {
        isWorking = true
        ContentBlockerController.fetchState { result in
            DispatchQueue.main.async {
                isWorking = false
                switch result {
                case .success(let state):
                    statusText = state.isEnabled
                        ? "Safari 內容阻擋器已啟用。"
                        : "擴充功能已安裝，但目前未啟用。請到 iPhone 設定中啟用。"
                case .failure(let error):
                    statusText = "狀態檢查失敗：\(error.localizedDescription)"
                }
            }
        }
    }

    private func reloadRules() {
        isWorking = true
        ContentBlockerController.reload { result in
            DispatchQueue.main.async {
                isWorking = false
                switch result {
                case .success:
                    statusText = "已要求 Safari 重新載入規則。請再檢查狀態。"
                case .failure(let error):
                    statusText = "規則重新載入失敗：\(error.localizedDescription)"
                }
            }
        }
    }

    private func installDNS() {
        isWorking = true
        DNSProtectionController.install { result in
            DispatchQueue.main.async {
                isWorking = false
                switch result {
                case .success:
                    dnsStatusText = "DNS 設定已安裝，請到 iOS 設定的 VPN 與網路／DNS 項目手動啟用。"
                case .failure(let error):
                    dnsStatusText = "DNS 設定安裝失敗：\(error.localizedDescription)"
                }
            }
        }
    }

    private func checkDNS() {
        isWorking = true
        DNSProtectionController.fetchStatus { result in
            DispatchQueue.main.async {
                isWorking = false
                switch result {
                case .success(let enabled):
                    dnsStatusText = enabled ? "DNS 防護設定目前已啟用。" : "DNS 設定存在但目前未啟用，請到 iOS 設定確認。"
                case .failure(let error):
                    dnsStatusText = "DNS 狀態檢查失敗：\(error.localizedDescription)"
                }
            }
        }
    }

    private func removeDNS() {
        isWorking = true
        DNSProtectionController.remove { result in
            DispatchQueue.main.async {
                isWorking = false
                switch result {
                case .success:
                    dnsStatusText = "已移除 Privacy Guard Pro DNS 設定。"
                case .failure(let error):
                    dnsStatusText = "DNS 設定移除失敗：\(error.localizedDescription)"
                }
            }
        }
    }
}
