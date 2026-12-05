public import IETF_RFC_6749

extension IETF.RFC.`7636`.Code {

    /// A code challenge (section 4.2) and the method that derives it from the verifier.
    public struct Challenge: Hashable, Sendable {

        public let rawValue: String

        public let method: Method

        /// Accepts a challenge received from a client: 43 to 128 unreserved characters (section 4.2).
        public init(_ rawValue: String, method: Method) throws(IETF.RFC.`6749`.Error) {
            try IETF.RFC.`7636`.Grammar.check(rawValue, parameter: "code_challenge")
            self.rawValue = rawValue
            self.method = method
        }

        /// The challenge that `method` derives from `verifier` (section 4.2).
        public init(verifier: IETF.RFC.`7636`.Code.Verifier, method: Method = .s256) {
            self.rawValue = verifier.challenge(method: method)
            self.method = method
        }
    }
}

extension IETF.RFC.`7636`.Code.Challenge {

    public static let parameter = "code_challenge"

    /// The two authorization request parameters (section 4.3).
    public var parameters: [IETF.RFC.`6749`.Parameter] {
        [
            .init(name: Self.parameter, value: rawValue),
            .init(name: Method.parameter, value: method.description),
        ]
    }

    /// The server's check of section 4.6: `method` applied to `verifier` gives this challenge.
    public func isVerified(by verifier: IETF.RFC.`7636`.Code.Verifier) -> Bool {
        let expected = verifier.challenge(method: method).utf8
        let actual = rawValue.utf8
        guard expected.count == actual.count else { return false }
        var difference: UInt8 = 0
        for (a, b) in zip(expected, actual) {
            difference |= a ^ b
        }
        return difference == 0
    }
}

extension IETF.RFC.`7636`.Code.Challenge: CustomStringConvertible {
    public var description: String { rawValue }
}
