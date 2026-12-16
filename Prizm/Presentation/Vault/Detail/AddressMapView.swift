import SwiftUI
import MapKit
import CoreLocation
import os.log

nonisolated struct AddressCoordinate: Equatable, Sendable {
    let latitude: Double
    let longitude: Double

    var location: CLLocationCoordinate2D { CLLocationCoordinate2D(latitude: latitude, longitude: longitude) }
}

/// Map locations of addresses shown in the detail pane, kept in memory only.
///
/// Privacy: looking an address up sends it to Apple (MapKit search). It happens only when
/// an address section is on screen, once per item revision and address, and never for
/// locked vaults; results are cleared on lock. Addresses and coordinates are never logged.
@MainActor
final class AddressLocationCache {
    static let shared = AddressLocationCache()
    static let capacity = 200

    nonisolated enum Entry: Equatable, Sendable {
        case found(AddressCoordinate)
        case notFound
    }

    private var entries: [String: Entry] = [:]
    private var order: [String] = []
    private let lookup: (String) async throws -> AddressCoordinate?
    private var lockObserver: NSObjectProtocol?
    private let logger = Logger(subsystem: "com.prizm", category: "AddressMap")

    init(lookup: ((String) async throws -> AddressCoordinate?)? = nil) {
        self.lookup = lookup ?? { try await AddressLocationCache.search($0) }
        lockObserver = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.removeAll() }
        }
    }

    /// One entry per item revision and address. The address enters the key only as a
    /// process-local hash, so keys never spell an address.
    nonisolated static func key(itemID: String, revision: Date?, field: String, address: String) -> String {
        "\(itemID):\(revision?.timeIntervalSince1970 ?? 0):\(field):\(address.hashValue)"
    }

    func cached(_ key: String) -> Entry? { entries[key] }

    /// Looks the address up unless it is cached. "Not found" is cached; network failures are
    /// not, so the next appearance tries again.
    func locate(_ address: String, key: String) async throws -> Entry {
        if let entry = entries[key] { return entry }
        let coordinate: AddressCoordinate?
        do {
            coordinate = try await lookup(address)
        } catch {
            logger.error("Address lookup failed: \(String(describing: type(of: error)), privacy: .public)")
            throw error
        }
        let entry = coordinate.map(Entry.found) ?? .notFound
        store(entry, for: key)
        return entry
    }

    func removeAll() {
        entries.removeAll()
        order.removeAll()
    }

    private func store(_ entry: Entry, for key: String) {
        if entries[key] == nil { order.append(key) }
        entries[key] = entry
        while order.count > Self.capacity { entries[order.removeFirst()] = nil }
    }

    /// MapKit search for an address. The request is made on the main actor, but MapKit runs
    /// the network lookup on its own queues; the main actor only waits for the result.
    static func search(_ address: String) async throws -> AddressCoordinate? {
        let request = MKLocalSearch.Request()
        request.naturalLanguageQuery = address
        request.resultTypes = .address
        do {
            let response = try await MKLocalSearch(request: request).start()
            guard let coordinate = response.mapItems.first?.placemark.coordinate,
                  CLLocationCoordinate2DIsValid(coordinate) else { return nil }
            return AddressCoordinate(latitude: coordinate.latitude, longitude: coordinate.longitude)
        } catch let error as MKError where error.code == .placemarkNotFound {
            return nil
        }
    }
}

/// A small, non-interactive Apple Maps preview of an address, with "Open in Maps".
/// When the lookup fails the section keeps showing the address text, with a short reason.
struct AddressMapView: View {
    let address: String
    let title: String
    let cacheKey: String
    var cache: AddressLocationCache = .shared

    private enum Phase: Equatable {
        case loading
        case found(AddressCoordinate)
        case unavailable(String)
    }

    @State private var phase: Phase = .loading
    @Environment(\.openURL) private var openURL

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.small) {
            switch phase {
            case .loading:
                ProgressView("Finding on the map…")
                    .controlSize(.small)
                    .font(Typography.utility)
            case .found(let coordinate):
                Map(initialPosition: .region(MKCoordinateRegion(center: coordinate.location,
                                                                latitudinalMeters: Self.spanMeters,
                                                                longitudinalMeters: Self.spanMeters)),
                    interactionModes: []) {
                    Marker(title, coordinate: coordinate.location)
                }
                .id(cacheKey)
                .frame(height: ControlMetrics.reviewTableMinHeight)
                .clipShape(RoundedRectangle(cornerRadius: ControlMetrics.cardCornerRadius, style: .continuous))
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Map showing the address")
            case .unavailable(let reason):
                Text(reason).font(Typography.utility).foregroundStyle(.secondary)
            }
            HStack(spacing: Spacing.headerGap) {
                Button("Open in Maps", systemImage: "map") {
                    if let url = mapsURL { openURL(url) }
                }
                .accessibilityHint("Opens this address in the Maps app")
                Spacer()
                Text("Map lookups send this address to Apple.")
                    .font(Typography.utility)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, Spacing.formRowVertical)
        .task(id: cacheKey) { await load() }
    }

    /// About three streets around the pin.
    private static let spanMeters: CLLocationDistance = 600

    private var mapsURL: URL? {
        var components = URLComponents()
        components.scheme = "https"
        components.host = "maps.apple.com"
        components.path = "/"
        var query = [URLQueryItem(name: "q", value: address)]
        if case .found(let coordinate) = phase {
            query.append(URLQueryItem(name: "ll", value: "\(coordinate.latitude),\(coordinate.longitude)"))
        }
        components.queryItems = query
        return components.url
    }

    private func load() async {
        if let entry = cache.cached(cacheKey) { return apply(entry) }
        phase = .loading
        do {
            let entry = try await cache.locate(address, key: cacheKey)
            guard !Task.isCancelled else { return }
            apply(entry)
        } catch is CancellationError {
            // The section scrolled away or the item changed; the next appearance retries.
        } catch {
            phase = .unavailable("The map is unavailable right now. The address is shown above.")
        }
    }

    private func apply(_ entry: AddressLocationCache.Entry) {
        switch entry {
        case .found(let coordinate): phase = .found(coordinate)
        case .notFound: phase = .unavailable("This address wasn't found on the map.")
        }
    }
}
