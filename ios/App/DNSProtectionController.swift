import Foundation
import NetworkExtension

/// Optional system DNS-over-HTTPS configuration.
/// The user must explicitly install it in the app and then enable it in iOS Settings.
enum DNSProtectionController {
    private static let manager = NEDNSSettingsManager.shared()
    private static let resolverName = "Cloudflare 1.1.1.1 for Families - Malware Protection"
    private static let resolverURLString = "https://security.cloudflare-dns.com/dns-query"

    enum ControllerError: LocalizedError {
        case invalidResolverURL

        var errorDescription: String? {
            switch self {
            case .invalidResolverURL:
                return "The DNS-over-HTTPS resolver URL is invalid."
            }
        }
    }

    static func install(completion: @escaping (Result<Void, Error>) -> Void) {
        guard let resolverURL = URL(string: resolverURLString),
              resolverURL.scheme == "https",
              resolverURL.host == "security.cloudflare-dns.com" else {
            completion(.failure(ControllerError.invalidResolverURL))
            return
        }

        manager.loadFromPreferences { loadError in
            if let loadError {
                completion(.failure(loadError))
                return
            }

            let settings = NEDNSOverHTTPSSettings(servers: ["1.1.1.2", "1.0.0.2"])
            settings.serverURL = resolverURL
            manager.localizedDescription = "Privacy Guard Pro DNS 防護（Cloudflare 惡意網域過濾）"
            manager.dnsSettings = settings

            manager.saveToPreferences { saveError in
                if let saveError {
                    completion(.failure(saveError))
                } else {
                    completion(.success(()))
                }
            }
        }
    }

    static func fetchStatus(completion: @escaping (Result<Bool, Error>) -> Void) {
        manager.loadFromPreferences { error in
            if let error {
                completion(.failure(error))
            } else {
                completion(.success(manager.isEnabled))
            }
        }
    }

    static func remove(completion: @escaping (Result<Void, Error>) -> Void) {
        manager.loadFromPreferences { loadError in
            if let loadError {
                completion(.failure(loadError))
                return
            }
            manager.removeFromPreferences { removeError in
                if let removeError {
                    completion(.failure(removeError))
                } else {
                    completion(.success(()))
                }
            }
        }
    }
}
