public import IETF_RFC_6749

extension IETF.RFC.`6749`.Token.Request {

    /// An access token request that carries `code_verifier` (section 4.5).
    public init(
        code: IETF.RFC.`6749`.Authorization.Code,
        redirectURI: IETF.RFC.`3986`.URI? = nil,
        clientID: IETF.RFC.`6749`.Client.Identifier? = nil,
        verifier: IETF.RFC.`7636`.Code.Verifier,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) {
        try IETF.RFC.`7636`.Grammar.check(
            extensions: extensions,
            against: [IETF.RFC.`7636`.Code.Verifier.parameter]
        )
        try self.init(
            code: code,
            redirectURI: redirectURI,
            clientID: clientID,
            extensions: [.init(name: IETF.RFC.`7636`.Code.Verifier.parameter, value: verifier.rawValue)]
                + extensions
        )
    }

    /// The code verifier of the request, or `nil` when the request has none (section 4.5).
    public var verifier: IETF.RFC.`7636`.Code.Verifier? {
        get throws(IETF.RFC.`6749`.Error) {
            try IETF.RFC.`7636`.Grammar
                .value(IETF.RFC.`7636`.Code.Verifier.parameter, in: extensions)
                .map { value throws(IETF.RFC.`6749`.Error) in
                    try IETF.RFC.`7636`.Code.Verifier(value)
                }
        }
    }
}
