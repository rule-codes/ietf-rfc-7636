internal import IETF_RFC_6749

extension IETF.RFC.`7636` {

    enum Grammar {}
}

extension IETF.RFC.`7636`.Grammar {

    /// `code-verifier = 43*128unreserved` (section 4.1) and `code-challenge = 43*128unreserved` (section 4.2).
    static let length: ClosedRange<Int> = 43...128

    /// `unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"` (section 4.1, from RFC 3986).
    static func isUnreserved(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, 0x2D, 0x2E, 0x5F, 0x7E: true
        default: false
        }
    }

    static func check(_ value: String, parameter: String) throws(IETF.RFC.`6749`.Error) {
        guard value.utf8.allSatisfy(isUnreserved) else {
            throw .invalidParameter(parameter, reason: "must contain only unreserved characters")
        }
        guard length ~= value.utf8.count else {
            throw .invalidParameter(
                parameter,
                reason: "must be 43 to 128 characters long, found \(value.utf8.count)"
            )
        }
    }

    /// The value of the parameter `name` in `parameters`, or `nil` when it is absent.
    static func value(
        _ name: String,
        in parameters: [IETF.RFC.`6749`.Parameter]
    ) throws(IETF.RFC.`6749`.Error) -> String? {
        var found: String?
        for parameter in parameters where parameter.name == name {
            guard found == nil else { throw .repeatedParameter(name) }
            found = parameter.value
        }
        return found
    }

    static func check(
        extensions: [IETF.RFC.`6749`.Parameter],
        against names: Set<String>
    ) throws(IETF.RFC.`6749`.Error) {
        for parameter in extensions where names.contains(parameter.name) {
            throw .repeatedParameter(parameter.name)
        }
    }
}
