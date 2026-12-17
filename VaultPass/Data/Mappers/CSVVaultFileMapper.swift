import Foundation

/// RFC 4180 CSV records from UTF-8 bytes: quoted fields, doubled quotes, commas and line breaks
/// inside quotes, CRLF or LF line ends, a leading byte-order mark and blank lines.
///
/// Lenient where exporters are sloppy: a quote inside an unquoted field is kept as text. Works on
/// bytes because `"`, `,`, CR and LF never occur inside a multi-byte UTF-8 sequence.
nonisolated enum CSVRecordParser {
    nonisolated struct Record: Equatable {
        var fields: [String]
        /// The file line the record starts on (1-based), for messages.
        var line: Int
        /// The file ended inside a quoted value; the record holds the rest of the file.
        var unterminated = false
    }

    private static let quote = UInt8(ascii: "\"")
    private static let comma = UInt8(ascii: ",")
    private static let carriageReturn = UInt8(ascii: "\r")
    private static let lineFeed = UInt8(ascii: "\n")

    static func parse(_ input: [UInt8]) -> [Record] {
        var bytes = input[...]
        if bytes.starts(with: [0xEF, 0xBB, 0xBF]) { bytes = bytes.dropFirst(3) }
        var records: [Record] = []
        var fields: [String] = []
        var field: [UInt8] = []
        var inQuotes = false
        var quoted = false
        var hasContent = false
        var line = 1
        var recordLine = 1
        var index = bytes.startIndex

        func finishField() {
            fields.append(String(decoding: field, as: UTF8.self))
            field.removeAll(keepingCapacity: true)
            quoted = false
        }

        while index < bytes.endIndex {
            let byte = bytes[index]
            index += 1
            if inQuotes {
                if byte == quote {
                    if index < bytes.endIndex, bytes[index] == quote {
                        field.append(quote)
                        index += 1
                    } else {
                        inQuotes = false
                    }
                } else {
                    if byte == lineFeed || (byte == carriageReturn && !(index < bytes.endIndex && bytes[index] == lineFeed)) {
                        line += 1
                    }
                    field.append(byte)
                }
                continue
            }
            switch byte {
            case quote:
                hasContent = true
                if field.isEmpty && !quoted {
                    inQuotes = true
                    quoted = true
                } else {
                    field.append(byte)
                }
            case comma:
                hasContent = true
                finishField()
            case carriageReturn, lineFeed:
                if byte == carriageReturn, index < bytes.endIndex, bytes[index] == lineFeed { index += 1 }
                finishField()
                if hasContent { records.append(Record(fields: fields, line: recordLine)) }
                fields.removeAll()
                hasContent = false
                line += 1
                recordLine = line
            default:
                hasContent = true
                field.append(byte)
            }
        }
        if hasContent || inQuotes {
            finishField()
            records.append(Record(fields: fields, line: recordLine, unterminated: inQuotes))
        }
        // The field buffer held plaintext; clear it before it is released.
        field.withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress, buffer.count > 0 { _ = memset_s(base, buffer.count, 0, buffer.count) }
        }
        return records
    }
}

/// Bitwarden CSV and browser password CSV files → VaultPass import batch.
///
/// Bitwarden's CSV (bitwarden/clients `BitwardenCsvImporter`): `folder, favorite, type, name,
/// notes, fields, reprompt, login_uri, login_username, login_password, login_totp`, types
/// `login` and `note`, custom fields as "name: value" lines split at the last ": ", website
/// addresses comma-separated. Browser exports: Chrome `name,url,username,password,note`, Safari
/// `Title,URL,Username,Password,Notes,OTPAuth`, Firefox `url,username,password,httpRealm,…`.
///
/// Every refused row is listed with its line number and the reason; the other rows still import.
/// Never writes files and never logs row contents.
nonisolated enum CSVVaultFileMapper {
    nonisolated enum Flavor: Equatable {
        case bitwarden, chrome, safari, firefox, generic

        var source: CredentialExchangeSource {
            // `Kind.onePasswordFile` is the file-import kind; `displayName` and `identifier` say which file.
            switch self {
            case .bitwarden: .init(kind: .onePasswordFile, displayName: "Bitwarden CSV file", identifier: "bitwarden-csv")
            case .chrome: .init(kind: .onePasswordFile, displayName: "Chrome passwords file", identifier: "csv-chrome")
            case .safari: .init(kind: .onePasswordFile, displayName: "Safari passwords file", identifier: "csv-safari")
            case .firefox: .init(kind: .onePasswordFile, displayName: "Firefox passwords file", identifier: "csv-firefox")
            case .generic: .init(kind: .onePasswordFile, displayName: "passwords file (CSV)", identifier: "csv")
            }
        }
    }

    private nonisolated struct Columns {
        let names: [String]
        func index(_ candidates: String...) -> Int? {
            for candidate in candidates { if let index = names.firstIndex(of: candidate) { return index } }
            return nil
        }
    }

    static func batch(data: Data) throws -> CredentialImportBatch {
        guard String(data: data, encoding: .utf8) != nil else { throw VaultFileImportError.unreadableFile }
        var bytes = [UInt8](data)
        defer {
            bytes.withUnsafeMutableBytes { buffer in
                if let base = buffer.baseAddress, buffer.count > 0 { _ = memset_s(base, buffer.count, 0, buffer.count) }
            }
        }
        var records = CSVRecordParser.parse(bytes)
        guard !records.isEmpty else { throw VaultFileImportError.unsupportedFormat }
        let header = records.removeFirst()
        guard !header.unterminated else { throw VaultFileImportError.malformedData }
        let columns = Columns(names: header.fields.map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))).lowercased()
        })
        guard let flavor = flavor(columns) else { throw VaultFileImportError.unsupportedFormat }
        guard records.count <= CredentialExchangeLimits.maximumImportItems else {
            throw CredentialExchangeError.limitExceeded(CredentialExchangeLimits.maximumImportItems)
        }
        var batch = CredentialImportBatch(drafts: [], pending: [])
        batch.source = flavor.source
        let nameColumn = flavor == .bitwarden ? columns.index("name") : columns.index("name", "title")
        for record in records {
            let name = nameColumn.flatMap { $0 < record.fields.count ? trimmed(record.fields[$0]) : nil }
            let label = "Line \(record.line)" + (name.map { ": \($0)" } ?? "")
            if record.unterminated {
                batch.pending.append(.init(title: label,
                    reason: "A quoted value is not closed, so this line and the rest of the file could not be read. Not imported"))
                continue
            }
            guard record.fields.count == columns.names.count else {
                batch.pending.append(.init(title: label,
                    reason: "Has \(record.fields.count) columns; the header has \(columns.names.count). Not imported"))
                continue
            }
            let row = Row(fields: record.fields, columns: columns)
            switch flavor == .bitwarden ? bitwardenRow(row) : browserRow(row) {
            case .success(let (draft, folder)):
                if let folder { batch.origins[draft.id] = CredentialImportOrigin(folderPath: String(folder.prefix(256))) }
                batch.drafts.append(draft)
            case .failure(let problem):
                batch.pending.append(.init(title: label, reason: problem.reason))
            }
        }
        return batch
    }

    private static func flavor(_ columns: Columns) -> Flavor? {
        let names = Set(columns.names)
        if names.contains("type"), names.contains("login_password") || names.contains("login_uri") { return .bitwarden }
        let hasSecret = columns.index("password", "login_password") != nil
        let hasUser = columns.index("username", "login_username", "user name", "login") != nil
        let hasSite = columns.index("url", "login_uri", "website", "uri") != nil
        guard hasSecret || (hasUser && hasSite) else { return nil }
        if names.contains("httprealm") || names.contains("formactionorigin") { return .firefox }
        if names.contains("otpauth") || (names.contains("title") && names.contains("url")) { return .safari }
        if names == ["name", "url", "username", "password", "note"] || names == ["name", "url", "username", "password"] {
            return .chrome
        }
        return .generic
    }

    // MARK: - Rows

    private nonisolated struct Row {
        let fields: [String]
        let columns: Columns
        func value(_ candidates: String...) -> String? {
            for candidate in candidates {
                if let index = columns.names.firstIndex(of: candidate), index < fields.count, let text = trimmed(fields[index]) {
                    return text
                }
            }
            return nil
        }
        /// Untrimmed, for secrets, usernames, notes and multi-line values: a username or password
        /// may begin or end with spaces, and trimming would change the credential itself.
        func raw(_ candidates: String...) -> String? {
            for candidate in candidates {
                if let index = columns.names.firstIndex(of: candidate), index < fields.count, !fields[index].isEmpty {
                    return fields[index]
                }
            }
            return nil
        }
    }

    private nonisolated enum RowProblem: Error {
        case unsupportedType(String)
        case nothingToImport

        var reason: String {
            switch self {
            case .unsupportedType(let type):
                "Bitwarden CSV files hold only logins and notes; type “\(type)” was not imported"
            case .nothingToImport: "Has nothing to import"
            }
        }
    }

    private static func bitwardenRow(_ row: Row) -> Result<(DraftVaultItem, String?), RowProblem> {
        let type = row.value("type")?.lowercased() ?? "login"
        let name = row.value("name")
        let notes = row.raw("notes")
        let fields = customFields(row.raw("fields"))
        let reprompt = row.value("reprompt") == "1" ? 1 : 0
        let favorite = ["1", "true"].contains(row.value("favorite")?.lowercased() ?? "")
        let content: ItemContent
        switch type {
        case "login":
            let uris = (row.raw("login_uri") ?? "").split(whereSeparator: { $0 == "," || $0.isNewline })
                .compactMap { trimmed(String($0)) }.map { LoginURI(uri: $0, matchType: nil) }
            let username = row.raw("login_username")
            let password = row.raw("login_password")
            let totp = row.value("login_totp")
            guard name != nil || notes != nil || !fields.isEmpty || !uris.isEmpty || username != nil
                    || password != nil || totp != nil else { return .failure(.nothingToImport) }
            content = .login(LoginContent(username: username, password: password, uris: uris, totp: totp,
                                          notes: notes, customFields: fields))
        case "note":
            guard name != nil || notes != nil || !fields.isEmpty else { return .failure(.nothingToImport) }
            content = .secureNote(SecureNoteContent(notes: notes, customFields: fields))
        default:
            return .failure(.unsupportedType(type))
        }
        return .success((draft(name: name ?? "Untitled", content: content, favorite: favorite, reprompt: reprompt),
                         row.value("folder")))
    }

    private static func browserRow(_ row: Row) -> Result<(DraftVaultItem, String?), RowProblem> {
        let url = row.value("url", "login_uri", "website", "uri")
        let username = row.raw("username", "login_username", "user name", "login")
        let password = row.raw("password", "login_password")
        let notes = row.raw("note", "notes", "comments", "extra")
        let totp = row.value("otpauth", "totp", "login_totp", "otp")
        guard url != nil || username != nil || password != nil || notes != nil || totp != nil else {
            return .failure(.nothingToImport)
        }
        let name = row.value("name", "title") ?? url.flatMap { host($0) } ?? username.flatMap { trimmed($0) } ?? "Untitled"
        let content = ItemContent.login(LoginContent(username: username, password: password,
            uris: url.map { [LoginURI(uri: $0, matchType: nil)] } ?? [], totp: totp, notes: notes, customFields: []))
        return .success((draft(name: name, content: content, favorite: false, reprompt: 0), row.value("folder", "group")))
    }

    /// Bitwarden writes one "name: value" per line and splits at the last ": " when reading.
    /// A line without ": " is kept as a field name with no value rather than dropped.
    private static func customFields(_ text: String?) -> [CustomField] {
        guard let text else { return [] }
        return text.split(whereSeparator: \.isNewline).compactMap { line in
            guard let separator = line.range(of: ": ", options: .backwards) else {
                let name = String(line).trimmingCharacters(in: .whitespaces)
                return name.isEmpty ? nil : CustomField(name: name, value: nil, type: .text, linkedId: nil)
            }
            return CustomField(name: String(line[..<separator.lowerBound]), value: String(line[separator.upperBound...]),
                               type: .text, linkedId: nil)
        }
    }

    private static func draft(name: String, content: ItemContent, favorite: Bool, reprompt: Int) -> DraftVaultItem {
        let now = Date()
        return DraftVaultItem(VaultItem(id: UUID().uuidString, name: name, isFavorite: favorite, isDeleted: false,
                                        creationDate: now, revisionDate: now, content: content, reprompt: reprompt))
    }

    /// Names an item that has no title column (Firefox): the website's host without "www.".
    private static func host(_ url: String) -> String? {
        guard let host = URLComponents(string: url.contains("://") ? url : "https://" + url)?.host, !host.isEmpty else {
            return nil
        }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }
}

nonisolated private func trimmed(_ text: String) -> String? {
    let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
    return value.isEmpty ? nil : value
}
