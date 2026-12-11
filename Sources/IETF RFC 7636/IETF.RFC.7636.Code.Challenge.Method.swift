public import IETF_RFC_6749

extension IETF.RFC.`7636`.Code.Challenge {

    @frozen public enum Method: String, Hashable, Sendable, CaseIterable {

        case plain = "plain"

        case s256 = "S256"
    }
}

extension IETF.RFC.`7636`.Code.Challenge.Method {

    public static let parameter = "code_challenge_method"

    public static let `default`: Self = .plain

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
