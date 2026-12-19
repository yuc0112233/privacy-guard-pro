import Foundation
import SafariServices

/// The extension bundle identifier is the host app bundle identifier plus .SafariContentBlocker.
enum ContentBlockerController {
    private static var extensionIdentifier: String? {
        guard let appIdentifier = Bundle.main.bundleIdentifier else {
            return nil
        }
        return appIdentifier + ".SafariContentBlocker"
    }

    enum ControllerError: LocalizedError {
        case missingExtensionIdentifier
        case missingState

        var errorDescription: String? {
            switch self {
            case .missingExtensionIdentifier:
                return "Unable to determine the host app bundle identifier."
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
