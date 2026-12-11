import Foundation

/// P15: one item in the store. Its fields, their names and kinds are encrypted together as one message, so no field can
/// be moved under another name or into another item (spec section 4). Values are bytes, not `String`, so callers can
/// zero them after use; a SwiftUI text field still makes a `String` copy, which the UI code says where it happens.
public struct VaultItem: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var type: ItemType
    public var title: String
    public var fields: [ItemField]
    public var urls: [String] = []
    public var tags: [String] = []
    public var favourite = false
    /// P16: kept, but out of search and fill.
    public var archived = false
    public var created: Date
    public var changed: Date
    public var source: ItemSource?
    /// P16: earlier values of fields, newest first. Inside the same encrypted body as the item.
    public var history: [FieldVersion] = []
    public var attachments: [AttachmentRef] = []

    public init(id: String = StoreKeyring.newId(), type: ItemType, title: String, fields: [ItemField]? = nil,
                urls: [String] = [], now: Date = Date()) {
        self.id = id; self.type = type; self.title = title
        self.fields = fields ?? type.template()
        self.urls = urls; created = now; changed = now
    }

    public func field(_ purpose: FieldPurpose) -> ItemField? { fields.first { $0.purpose == purpose } }

    /// Sets a field's value, keeping the old one in history when it changes (P16).
    public mutating func set(_ fieldId: String, _ value: Data, now: Date = Date()) {
        guard let i = fields.firstIndex(where: { $0.id == fieldId }), fields[i].value != value else { return }
        if !fields[i].value.isEmpty { history.insert(FieldVersion(field: fieldId, value: fields[i].value, until: now), at: 0) }
        fields[i].value = value
        changed = now
    }
}

public struct ItemField: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var label: String
    public var kind: FieldKind
    public var value: Data
    public var purpose: FieldPurpose?

    public init(id: String = StoreKeyring.newId(), label: String, kind: FieldKind, value: Data = Data(), purpose: FieldPurpose? = nil) {
        self.id = id; self.label = label; self.kind = kind; self.value = value; self.purpose = purpose
    }

    /// Hidden kinds never reach the index, the list or a log; showing one needs Touch ID (S35).
    public var isHidden: Bool { kind.isHidden }
}

public enum FieldKind: String, Codable, Sendable, CaseIterable {
    case text, hidden, multiline, markdown, url, email, phone, date, monthYear, pin, otpURI, cardNumber
    case sshPrivateKey, sshPublicKey
    /// Stored as the source gave it; not usable until P3.
    case passkey

    public var isHidden: Bool {
        switch self {
        case .hidden, .pin, .otpURI, .cardNumber, .sshPrivateKey, .passkey: true
        default: false
        }
    }
}

/// What a field is for, so fill, health and the importer find the username or the card number without guessing from
/// a label in some language.
public enum FieldPurpose: String, Codable, Sendable {
    case username, password, otp, notes, number, code, pin, expiry, holder, licenceKey, privateKey, publicKey, key, host,
         port, database, network, iban, bic, accountNumber, documentNumber, issued, expires
}

public enum ItemType: String, Codable, Sendable, CaseIterable {
    case login, password, note, card, identity, identityDocument, bankAccount, wifi, softwareLicence, sshKey,
         apiCredential, server, database, emailAccount, document

    /// The fields a new item of this type starts with (spec section 6). Users add custom fields of any kind.
    public func template() -> [ItemField] {
        func f(_ label: String, _ kind: FieldKind, _ purpose: FieldPurpose? = nil) -> ItemField { ItemField(label: label, kind: kind, purpose: purpose) }
        let notes = f("Notes", .markdown, .notes)
        let login = [f("Username", .text, .username), f("Password", .hidden, .password), f("One-time code", .otpURI, .otp)]
        switch self {
        case .login: return login + [notes]
        case .password: return [f("Password", .hidden, .password), notes]
        case .note: return [notes]
        case .card:
            return [f("Cardholder", .text, .holder), f("Number", .cardNumber, .number), f("Expiry", .monthYear, .expiry),
                    f("Security code", .pin, .code), f("PIN", .pin, .pin), f("Brand", .text), f("Billing address", .multiline), notes]
        case .identity:
            return [f("First name", .text), f("Last name", .text), f("Birth date", .date), f("Email", .email), f("Phone", .phone),
                    f("Address", .multiline), f("Company", .text), notes]
        case .identityDocument:
            return [f("Kind", .text), f("Number", .hidden, .documentNumber), f("Issuer", .text), f("Issued", .date, .issued),
                    f("Expires", .date, .expires), notes]
        case .bankAccount:
            return [f("Bank", .text), f("Holder", .text, .holder), f("Account number", .hidden, .accountNumber),
                    f("IBAN", .hidden, .iban), f("BIC/SWIFT", .text, .bic), f("PIN", .pin, .pin), notes]
        case .wifi: return [f("Network name", .text, .network), f("Password", .hidden, .password), f("Security", .text), notes]
        case .softwareLicence:
            return [f("Product", .text), f("Licence key", .hidden, .licenceKey), f("Licensed to", .text), f("Email", .email),
                    f("Purchased", .date), f("Expires", .date, .expires), notes]
        case .sshKey:
            return [f("Private key", .sshPrivateKey, .privateKey), f("Public key", .sshPublicKey, .publicKey), f("Fingerprint", .text),
                    f("Comment", .text), notes]
        case .apiCredential: return [f("Key", .hidden, .key), f("Host", .text, .host), notes]
        case .server, .emailAccount: return login + [f("Host", .text, .host), f("Port", .text, .port), f("Protocol", .text), notes]
        case .database:
            return login + [f("Host", .text, .host), f("Port", .text, .port), f("Database", .text, .database), notes]
        case .document: return [notes]
        }
    }
}

public struct ItemSource: Codable, Equatable, Sendable {
    public var app: String
    public var kind: String
    public var sourceId: String?
    public var importedAt: Date
    public init(app: String, kind: String, sourceId: String? = nil, importedAt: Date = Date()) {
        self.app = app; self.kind = kind; self.sourceId = sourceId; self.importedAt = importedAt
    }
}

public struct FieldVersion: Codable, Equatable, Sendable {
    public var field: String
    public var value: Data
    public var until: Date
}

public struct AttachmentRef: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var size: Int
    public var mediaType: String
}
