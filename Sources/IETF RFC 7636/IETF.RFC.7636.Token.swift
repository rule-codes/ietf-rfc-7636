public import IETF_RFC_6749

extension IETF.RFC.`7636` {

    @frozen public enum Token {}
}

extension IETF.RFC.`7636`.Token {

    public static func request(
        code: IETF.RFC.`6749`.Authorization.Code,
        redirectURI: IETF.RFC.`3986`.URI? = nil,
        clientID: IETF.RFC.`6749`.Client.Identifier? = nil,
        verifier: IETF.RFC.`7636`.Code.Verifier,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`6749`.Token.Request {
        try IETF.RFC.`7636`.Grammar.check(
            extensions: extensions,
            against: [IETF.RFC.`7636`.Code.Verifier.parameter]
        )
        return try IETF.RFC.`6749`.Token.Request(
            code: code,
            redirectURI: redirectURI,
            clientID: clientID,
            extensions: verifier.parameters + extensions
        )
    }

    public static func verifier(
        in request: IETF.RFC.`6749`.Token.Request
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7636`.Code.Verifier? {
        try IETF.RFC.`7636`.Grammar
            .value(IETF.RFC.`7636`.Code.Verifier.parameter, in: request.extensions)
            .map { value throws(IETF.RFC.`6749`.Error) in
                try IETF.RFC.`7636`.Code.Verifier(value)
            }
    }
}
