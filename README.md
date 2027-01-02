# ietf-rfc-7636

An independent implementation of IETF RFC 7636. Not affiliated with, endorsed by or certified by the IETF.

Use this package when an OAuth 2.0 client protects its authorization code grant with PKCE, or when a server checks it.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Only this package's own tests cover it: no public test program and no public test data does.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-7636", branch: "main")`
- `.product(name: "IETF RFC 7636", package: "ietf-rfc-7636")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 7636` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_7636

- `IETF.RFC.7636` (enum)
- `IETF.RFC.7636.Authorization` (enum)
- `IETF.RFC.7636.Code` (enum)
- `IETF.RFC.7636.Code.Challenge` (struct)
- `IETF.RFC.7636.Code.Challenge.Method` (enum)
- `IETF.RFC.7636.Code.Verifier` (struct)
- `IETF.RFC.7636.Token` (enum)

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).
