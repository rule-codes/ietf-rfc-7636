# ietf-rfc-7636

Use this package when an OAuth 2.0 client protects its authorization code grant with PKCE, or when a server checks it. Make a `IETF.RFC.`7636`.Code.Verifier` from random bytes you supply with `init(bytes:)`; derive the `IETF.RFC.`7636`.Code.Challenge` from it with `init(verifier:method:)`; send the challenge with the `IETF.RFC.`6749`.Authorization.Request` initializer that takes `challenge:`, and the verifier with the `IETF.RFC.`6749`.Token.Request` initializer that takes `verifier:`. A server reads them back with the requests' `challenge` and `verifier` properties and compares them with `isVerified(by:)`. Malformed input throws `IETF.RFC.`6749`.Error`. The package has no random source of its own and makes no HTTP requests; the authorization code grant itself is swift-ietf-rfc-6749.

## Laws

- A verifier and a challenge are 43 to 128 characters from the unreserved set: ASCII letters, digits and `-._~` (sections 4.1 and 4.2). Other lengths or characters are refused as `invalidParameter`.
- `init(bytes:)` makes the verifier the base64url encoding of the bytes without padding (RFC 4648 section 5), so 32 to 96 octets give a permitted length and other counts are refused. Section 4.1 recommends 32 octets, which give 43 characters.
- The method `plain` makes the challenge equal to the verifier. The method `S256` makes it the unpadded base64url encoding of the SHA-256 digest of the verifier's ASCII bytes (section 4.2). `S256` is the default when a challenge is made from a verifier.
- Method names are case-sensitive: only `plain` and `S256` are read; any other value is refused as `invalidParameter`.
- The authorization request writes `code_challenge` and then `code_challenge_method` after the RFC 6749 parameters and before the other `extensions`. The method is always written, `plain` included.
- Reading an authorization request with `code_challenge` and no `code_challenge_method` gives the method `plain` (section 4.3). A `code_challenge_method` without a `code_challenge` is refused as `missingParameter`. A request with neither has no challenge.
- The token request writes `code_verifier` after the RFC 6749 parameters and before the other `extensions` (section 4.5). A request without it has no verifier.
- Either parameter appearing twice is refused as `repeatedParameter`, and so is an extension that uses one of these names when the initializer already writes it.
- `isVerified(by:)` applies the challenge's method to the verifier and compares the result with the challenge, byte for byte, in time that does not depend on where the first difference is (section 4.6).
- Writing a request and reading it back gives an equal request, with the same challenge or verifier.
