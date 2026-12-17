import Foundation
import os.log

/// Fetches one range from the Pwned Passwords API.
nonisolated protocol PwnedPasswordsRangeFetching: Sendable {
    /// The response body for a five-character uppercase hex prefix. Throws `BreachCheckError`
    /// or `CancellationError`.
    func fetchRange(prefix: String) async throws -> String
}

/// URLSession client for `GET https://api.pwnedpasswords.com/range/{prefix}`.
///
/// Privacy:
/// - Only the five-character SHA-1 prefix is in the request; no account, item or app data.
/// - `Add-Padding: true` asks the service to pad every response with fake zero-count entries, so
///   the response size does not hint at which prefix was requested.
/// - The User-Agent is the generic "VaultPass" (the service rejects requests without one).
/// - The session is ephemeral with no URL cache or cookies, so prefixes and responses are never
///   written to disk.
/// - Nothing about the request is logged.
nonisolated final class PwnedPasswordsRangeClient: PwnedPasswordsRangeFetching {

    typealias Transport = @Sendable (URLRequest) async throws -> (Data, URLResponse)
    typealias Sleeper = @Sendable (Duration) async throws -> Void

    static let baseURL = URL(string: "https://api.pwnedpasswords.com/range/")!
    static let userAgent = "VaultPass"
    /// Bounds the wait a `Retry-After` header can impose.
    static let maximumRetryDelay: Duration = .seconds(30)
    static let defaultRetryDelay: Duration = .seconds(2)

    private let transport: Transport
    private let sleep: Sleeper
    private let maxRateLimitRetries: Int
    private let logger = Logger(subsystem: "com.vaultpass", category: "BreachCheck")

    init(transport: Transport? = nil, sleep: Sleeper? = nil, maxRateLimitRetries: Int = 2) {
        if let transport {
            self.transport = transport
        } else {
            let session = Self.makeSession()
            self.transport = { request in try await session.data(for: request) }
        }
        self.sleep = sleep ?? { duration in try await Task.sleep(for: duration) }
        self.maxRateLimitRetries = maxRateLimitRetries
    }

    static func makeSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = 15
        return URLSession(configuration: configuration)
    }

    static func request(prefix: String) -> URLRequest {
        var request = URLRequest(url: baseURL.appendingPathComponent(prefix))
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        return request
    }

    static func isValidPrefix(_ prefix: String) -> Bool {
        prefix.count == 5 && prefix.allSatisfy { $0.isHexDigit && ($0.isNumber || $0.isUppercase) }
    }

    func fetchRange(prefix: String) async throws -> String {
        // Guards against ever sending more than a five-character prefix.
        guard Self.isValidPrefix(prefix) else { throw BreachCheckError.invalidResponse }
        var retries = 0
        while true {
            try Task.checkCancellation()
            let exchange: (Data, URLResponse)
            do {
                exchange = try await transport(Self.request(prefix: prefix))
            } catch let error as URLError {
                throw try Self.map(error)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                logger.error("Breach lookup failed with an unexpected transport error")
                throw BreachCheckError.serviceUnavailable
            }
            let (data, response) = exchange
            guard let http = response as? HTTPURLResponse else { throw BreachCheckError.invalidResponse }
            switch http.statusCode {
            case 200:
                guard let body = String(data: data, encoding: .utf8) else { throw BreachCheckError.invalidResponse }
                return body
            case 429:
                guard retries < maxRateLimitRetries else {
                    logger.error("Breach lookup rate limited after retries")
                    throw BreachCheckError.rateLimited
                }
                retries += 1
                try await sleep(Self.retryDelay(http.value(forHTTPHeaderField: "Retry-After")))
            default:
                logger.error("Breach lookup returned HTTP \(http.statusCode, privacy: .public)")
                throw BreachCheckError.serviceUnavailable
            }
        }
    }

    /// `Retry-After` in whole seconds (RFC 9110 §10.2.3), clamped to 1...30 s. The HTTP-date form
    /// is not used by this service; it falls back to the default.
    static func retryDelay(_ header: String?) -> Duration {
        guard let header, let seconds = Int(header.trimmingCharacters(in: .whitespaces)) else { return defaultRetryDelay }
        return min(max(.seconds(seconds), .seconds(1)), maximumRetryDelay)
    }

    /// Connection problems become `.offline`; a cancelled request becomes `CancellationError`.
    static func map(_ error: URLError) throws -> BreachCheckError {
        switch error.code {
        case .cancelled:
            throw CancellationError()
        case .notConnectedToInternet, .networkConnectionLost, .cannotFindHost, .cannotConnectToHost,
             .dnsLookupFailed, .timedOut, .internationalRoamingOff, .dataNotAllowed, .callIsActive:
            return .offline
        default:
            return .serviceUnavailable
        }
    }
}

/// Parses a range response: lines of `SUFFIX:COUNT`, where SUFFIX is the remaining 35 hex
/// characters of a SHA-1 hash. Padding lines have a count of 0 and mean "not breached".
nonisolated enum PwnedRangeResponseParser {
    /// Suffix (uppercase) to breach count, for every line in the body including padding.
    static func counts(in body: String) throws -> [String: Int] {
        var result: [String: Int] = [:]
        for rawLine in body.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let parts = line.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2, parts[0].count == 35, parts[0].allSatisfy(\.isHexDigit),
                  !parts[1].isEmpty, parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
                  let count = Int(parts[1]) else {
                throw BreachCheckError.invalidResponse
            }
            result[parts[0].uppercased()] = count
        }
        return result
    }

    /// The suffixes from `wanted` that appear with a count above zero.
    static func breachedSuffixes(in body: String, among wanted: Set<String>) throws -> Set<String> {
        let counts = try counts(in: body)
        return wanted.filter { (counts[$0] ?? 0) > 0 }
    }
}
