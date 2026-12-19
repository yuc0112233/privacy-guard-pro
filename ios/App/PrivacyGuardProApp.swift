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

                Text("請到 iPhone 設定中的 Safari 內容阻擋器設定，手動啟用本擴充功能。未啟用前，規則不會生效。")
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
}
