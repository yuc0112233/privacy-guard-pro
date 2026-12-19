import Foundation

/// Safari asks this extension for the current compiled content-blocking rule list.
/// Add blocker-list.json to this extension target's Copy Bundle Resources.
final class ActionRequestHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        guard let ruleURL = Bundle.main.url(forResource: "blocker-list", withExtension: "json") else {
            context.cancelRequest(withError: NSError(
                domain: "PrivacyGuardContentBlocker",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing blocker-list.json in extension bundle."]
            ))
            return
        }

        guard let provider = NSItemProvider(contentsOf: ruleURL) else {
            context.cancelRequest(withError: NSError(
                domain: "PrivacyGuardContentBlocker",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Unable to create a rule-list attachment."]
            ))
            return
        }

        let item = NSExtensionItem()
        item.attachments = [provider]
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
