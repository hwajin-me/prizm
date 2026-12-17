import Foundation
import SafariServices

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let input = (context.inputItems.first as? NSExtensionItem)?.userInfo?[SFExtensionMessageKey] as? [String: Any]
        Task { @MainActor in
            let response: [String: Any]
            if let input { response = await SafariWebVaultSession.shared.respond(input) }
            else { response = SafariWebResponse.failure("invalid", status: "invalid") }
            let item = NSExtensionItem()
            item.userInfo = [SFExtensionMessageKey: SafariWebResponse.jsonSafe(response)]
            context.completeRequest(returningItems: [item])
        }
    }
}
