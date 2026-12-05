public import IETF_RFC_6749

extension IETF.RFC.`7636`.Code.Challenge {

    /// The code challenge method (section 4.2).
    public enum Method: String, Hashable, Sendable, CaseIterable {

        /// `code_challenge = code_verifier`
        case plain = "plain"

        /// `code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`
        case s256 = "S256"
    }
}

extension IETF.RFC.`7636`.Code.Challenge.Method {

    public static let parameter = "code_challenge_method"

    /// The method a server assumes when the request has no `code_challenge_method` (section 4.3).
    public static let `default`: Self = .plain

    /// Reads the value of `code_challenge_method`. The names are case-sensitive (section 4.2).
    public init(_ rawValue: String) throws(IETF.RFC.`6749`.Error) {
        guard let method = Self(rawValue: rawValue) else {
            throw .invalidParameter(
                Self.parameter,
                reason: "must be 'plain' or 'S256', found '\(rawValue)'"
            )
        }
        self = method
    }

}

extension IETF.RFC.`7636`.Code.Challenge.Method: CustomStringConvertible {
    public var description: String { rawValue }
}
