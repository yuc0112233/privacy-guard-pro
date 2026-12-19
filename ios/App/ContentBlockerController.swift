import Foundation
import SafariServices

/// Set PrivacyGuardContentBlockerBundleIdentifier in the containing app's Info.plist
/// to the exact bundle identifier of the Content Blocker Extension target.
enum ContentBlockerController {
    private static var extensionIdentifier: String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: "PrivacyGuardContentBlockerBundleIdentifier") as? String else {
            return nil
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    enum ControllerError: LocalizedError {
        case missingExtensionIdentifier
        case missingState

        var errorDescription: String? {
            switch self {
            case .missingExtensionIdentifier:
                return "Set PrivacyGuardContentBlockerBundleIdentifier to the extension target's bundle identifier."
            case .missingState:
                return "Safari did not return a content blocker state."
            }
        }
    }

    static func reload(completion: @escaping (Result<Void, Error>) -> Void) {
        guard let identifier = extensionIdentifier else {
            completion(.failure(ControllerError.missingExtensionIdentifier))
            return
        }

        SFContentBlockerManager.reloadContentBlocker(withIdentifier: identifier) { error in
            if let error {
                completion(.failure(error))
            } else {
                completion(.success(()))
            }
        }
    }

    static func fetchState(completion: @escaping (Result<SFContentBlockerState, Error>) -> Void) {
        guard let identifier = extensionIdentifier else {
            completion(.failure(ControllerError.missingExtensionIdentifier))
            return
        }

        SFContentBlockerManager.getStateOfContentBlocker(withIdentifier: identifier) { state, error in
            if let error {
                completion(.failure(error))
            } else if let state {
                completion(.success(state))
            } else {
                completion(.failure(ControllerError.missingState))
            }
        }
    }
}
