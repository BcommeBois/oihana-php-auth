# Changelog

All notable changes to **oihana/php-auth** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `oihana\auth\enums\CasbinSubject` : the prefixes of a Casbin subject. `NUMERIC_PREFIX` (`n_`) is the prefix `casbinSafeSubject()` puts before a subject made of digits only ; `SERVICE_PREFIX` (`service:`) is the prefix of the subject of a service, whose key follows it (`service:abc123`). Code that recognises or builds a subject reads them rather than writing the prefixes again — an application that copies the rule of `casbinSafeSubject()` instead of calling it keeps computing the former form the day the rule changes, and looks for a subject that is not there.

### Changed

- `casbinSafeSubject()` reads its prefix from `CasbinSubject::NUMERIC_PREFIX`. Its result does not change. Its docblock no longer points to `docs/fr/auth/tips.md`, a page of an application, not of the library ; it points to the constant.
- Documentation : `wiki/{fr,en}/tips.md` names the two constants, and says how the subject of a service is written.
- Documentation : `wiki/{fr,en}/capabilities.md` and `wiki/{fr,en}/permissions.md` take another example of a capability that overrides a business rule, `PARAM:discount.limit.override`.

### Removed

- **BREAKING** — `UsersPermissionsTrait::USERS_BYPASS_LEVEL_HIERARCHY` (`users:bypass.level.hierarchy`), also read as `AuthPermissions::USERS_BYPASS_LEVEL_HIERARCHY`. The permission was meant to lift the rule of the role levels. `oihana/php-api` had no effect to give it for the email and the photo of an account, and for the account itself only when the controller declared its capabilities on `/users`, which nothing said. The rule has no exception any more. An application that names it takes the line out of its definitions, and the permission out of its base.

## [0.4.0] - 2026-11-24

The JWKS keys survive an identity provider that is out of reach, and a token
that could not be checked is no longer reported as a token that failed.
`PermissionSubjectResolverInterface` becomes invalidable — the one breaking
change of this release.

### Added

- `oihana\auth\exceptions\IdTokenUnverifiableException`, thrown by `IdTokenValidator::validate()` when the id_token **could not be checked** : the signing keys are neither cached nor reachable, or the fresh keys of a rotation cannot be fetched. Nothing is known of such a token, which may be perfectly good. It **extends `IdTokenValidationException`**, so code written before it existed catches the parent and behaves as it did ; an application that wants to answer an outage (`503`) rather than a refusal (`401`) catches it first.
- `PoliciesPermissionsTrait::POLICIES_SERVICES_LIST` (`policies.services:list`), exposed on `AuthPermissions` : lists the services that depend on a policy, and gates the inverse `services[]` projection of `GET /policies` and `GET /policies/{id}` under `?skin=full` — the twin of `POLICIES_ROLES_LIST` for the other inverse view. Distinct from `services:list`, so browsing every service and seeing which ones depend on a policy stay two separate rights. The docblock of `SERVICES_LIST` no longer claims it gates that projection, and the one of `POLICIES_ROLES_LIST` no longer says its route « is not registered yet » — a state of one application, not of the library.
- `tests/oihana/auth/PermissionSubjectResolverInterfaceTest.php`: reflection-based contract test locking down the resolver surface — the `Invalidable` inheritance, the three declared methods, the `invalidate() : void` signature, and the fact that a PHPUnit double can satisfy the whole contract. It is marked `#[CoversNothing]` on purpose: an interface holds no executable line, so declaring it as a coverage target raises a PHPUnit warning that `failOnWarning` turns into a failed suite.

### Changed

- `IdTokenValidator` no longer reports as invalid a token it could not check. It read the keys inside the `try` that decodes and caught everything : with an empty key set, the decoding raised an error the token had nothing to do with, and `validate()` threw `IdTokenValidationException`, "signature or format invalid". The keys are now read outside that `try` ; an empty set, or a read that raises, throws `IdTokenUnverifiableException`. A token that is expired, malformed or signed by an unknown key is still an `IdTokenValidationException`.
- Documentation: `wiki/{fr,en}/error-handling.md` said an expired id_token let the `ExpiredException` of `firebase/php-jwt` through, and showed a `catch` for it. It never did : the validator catches it, and the token comes out as "signature or format invalid". The page says so, and shows the two exceptions of the library in the order they are caught.
- `JwksKeyFetcher` reads its durations through `static::` (`CACHE_TTL`, `REFRESH_COOLDOWN`, `FAILURE_TTL`), so a subclass redefining a constant changes the behaviour without rewriting a method. The private `$lastRefresh` property is gone. No signature changes : `getKeys()` and `refreshKeys()` still return an array, empty when no key could be served.
- Documentation: the wiki states what `[]` means for a caller — "no key could be served", never "this token is refused" — and what each method returns in each situation (`wiki/{fr,en}/error-handling.md`, `wiki/{fr,en}/auth.md`).
- Testing: `JwksKeyFetcherTest` is rewritten around a Memcached double backed by an array, shared between two fetchers — what one writes, the other reads, which is the point of keeping the markers in the cache. The suite now counts 211 tests, with 100% line / method / class coverage.
- **BREAKING** — `oihana\auth\PermissionSubjectResolverInterface` now extends `oihana\interfaces\Invalidable` (from `oihana/php-core`). Implementors must add an `invalidate() : void` method that drops the cached subject → `(object, action)` map, so a policy change can force the next `resolve()` / `getMap()` to rebuild it. Test doubles built with `getMockBuilder()->onlyMethods([...])` must list `invalidate` as well, otherwise the generated double is abstract and the test process dies.
- Documentation: the permission traits (`Me`, `Users`, `Roles`, `Policies`, `Services`) and `AuthPermissions` no longer name a file or a test suite of one application (`api/configs/auth-seed.toml`, `App\Enums\Permissions`, `AuthSeedTest`) — none of them exists in this library. They now state the invariant itself : each constant is a permission subject, which an application granting it must declare in its own seed of permissions. No code change.
- Testing: migrated `phpunit.xml` to the PHPUnit 13.3 schema. The constraint is `phpunit/phpunit: ^13`, so a plain `composer install` moved the suite from 13.2 to 13.3, where the runner started reporting two issues and exiting with code `1` on an otherwise green suite : the `cacheResult` attribute is deprecated in favour of `recordTestRunHistory`, and `executionOrder="depends,defects"` warns that it cannot order by defects while that history is disabled. The two settings had in fact always contradicted each other — `defects` ordering needs the history `cacheResult="false"` was turning off, so it was inert — and the deliberate no-history choice is kept : `recordTestRunHistory="false"`, `executionOrder="depends"`. No test behaviour change ; `composer test` exits with `0` again.
- Testing: upgraded PHPUnit from `^12` to `^13` (13.2.5), which also pulls `phpunit/php-code-coverage` 14.x and the matching `sebastian/*` majors. `phpunit.xml` now points at the 13.2 schema; no configuration option was deprecated by the upgrade. Note that PHPUnit 13 requires **PHP >= 8.4.1**, a stricter floor than the library's own `>=8.4` — contributors on 8.4.0 need a patch upgrade to install the dev dependencies. The suite passes unchanged: 181 tests, 100% line / method / class coverage.

### Fixed

- `JwksKeyFetcher::refreshKeys()` no longer drops the cached keys before fetching the new ones. It used to delete the cache entry first : a refresh that then failed left no key at all, so a single token with a wrong signature, arriving while the endpoint was out of reach, turned that outage into the failure of every verification. The endpoint is now called first ; its answer **replaces** the cached keys, and a failed call leaves them in place. A failed refresh answers `[]` — the caller has just found that the cached keys do not verify its token, and handing them back would have it conclude "refused" of a token a new key may have signed.
- The limit of one forced refresh per `REFRESH_COOLDOWN` now holds from one process to the next. It was kept in a property of the object (`$lastRefresh`), which a process-per-request runtime rebuilds on every request : the limit started again from zero each time, and a stream of tokens with a wrong signature called the endpoint once each. It is now a cache entry, `JwksKeyFetcher::REFRESHED_KEY` (`jwks:refreshed`), claimed with an atomic `Memcached::add()` so that two requests arriving together do not both refresh. Only a refresh that **succeeded** holds it : a failed one releases it, so the tokens signed by a new key are not refused for a minute.
- `JwksKeyFetcher` parses the answer of the endpoint **before** caching it. It used to cache the raw body first and parse it afterwards : a body that is not a key set — the error page of a proxy, a truncated document, an empty `keys` array — was kept for `CACHE_TTL` and failed every verification for that whole hour, long after the endpoint had started answering properly again. Such an answer is now a failure of the call : nothing is cached, the failure is remembered for `FAILURE_TTL`, and a forced refresh leaves the cached keys in place. A cache entry that no longer parses — one cached before this change — is dropped the first time it is read. `getKeys()` and `refreshKeys()` no longer let the parser's exception through : a document that cannot be read yields `[]`, and says why in the logs.
- A failed call to the endpoint is remembered for `JwksKeyFetcher::FAILURE_TTL` seconds (5), under `JwksKeyFetcher::UNAVAILABLE_KEY` (`jwks:unavailable`). Until then no other call is made : keys that are not cached are answered as unavailable at once, instead of every request waiting for the timeout of an endpoint that is down. Cached keys are still served. An endpoint answering an empty body is a failure too, and is no longer cached as the keys.

## [0.3.0] - 2026-06-21

Dependency refactor: `php-auth` now depends on the focused
`oihana/php-controllers` package instead of the monolithic
`oihana/php-system`. No code or public-API change.

### Changed

- Dependencies: replaced `oihana/php-system` with the focused `oihana/php-controllers` package (which transitively brings `oihana/php-models`, `oihana/php-logging` and `oihana/php-traits`). `php-auth` only consumes the `oihana\controllers` namespace (`ControllerParam`, `PrepareFilter`, `PrepareSearch`, `PrepareSkin`), so this drops the heavy Slim/Twig/Symfony stack that `php-system` pulled in. No code or public-API change.

## [0.2.0] - 2026-06-14

Maintenance release: full test coverage, coverage tooling and CI. No breaking
changes — the only public-surface addition is an optional constructor argument
on `JwksKeyFetcher`.

### Added

- Test coverage tooling: `tools/clover-to-markdown.php` (PHPUnit Clover → Markdown summary — global line/method/class percentages, per-directory table, least-covered files and a local `history.json` trend log) and the `coverage` / `coverage:md` Composer scripts.
- Continuous integration: `.github/workflows/ci.yml` runs `composer validate --strict` and the PHPUnit suite on PHP 8.4 (with the required PHP extensions and `libmemcached` installed for `ext-memcached`).
- `CONTRIBUTING.md`: setup, tests & coverage commands and testing philosophy.
- Test suite grown from 148 to **177 tests**, bringing the library to **100% line, method and class coverage**. New coverage for `EnforcerTrait`, `DocumentsControllerCapabilitiesTrait`, the `IdTokenValidator` end-to-end path (over a real forged RS256 signature, including key-rotation retry and expiry), the `JwksKeyFetcher` fetch-and-cache path, and the remaining capability-guard edge cases.
- `JwksKeyFetcher` accepts an optional Guzzle `Client` as a fourth constructor argument (defaulting to the previous TLS-verifying, 10s-timeout client), allowing the JWKS fetch path to be driven by a mocked transport in tests.

### Changed

- `JwksKeyFetcher` inlines its single-use `fetchJwks()` into `getKeys()` and reads its HTTP client from the injected dependency.
- Guzzle client options are expressed with `GuzzleOption` constants instead of raw string keys.
- `DocumentsControllerCapabilitiesTrait::prepareSearch()` drops an unreachable null-config guard (and its redundant second config lookup); behaviour is unchanged.

### Fixed

- Trait test classes now declare their target with `#[CoversTrait]` instead of the invalid `#[CoversClass]`, which under coverage raised "not a valid target" warnings and recorded no coverage for those tests.

### Dependencies

- Declare `ext-openssl` as a runtime requirement: RS256 id_token verification (`JWT::decode` / `JWK::parseKeySet`) relies on it and `firebase/php-jwt` does not declare it itself.

## [0.1.0] - 2026-05-31

### Added

- Dependency on `oihana/php-core` (`dev-main`) for shared encoding helpers.
- Initial scaffold: Composer manifest, PHPUnit 12 + phpDocumentor 3 configuration, MPL-2.0 license, README, CHANGELOG, sibling-aligned folder layout (`src/`, `tests/`, `wiki/`, `assets/`, `docs/`).
- Source code under `src/oihana/auth/` (34 PHP files):
  - Public interfaces `CapabilityEnforcerInterface` and `PermissionSubjectResolverInterface`.
  - Casbin layer: `CapabilityEnforcer` + `EnforcerTrait`.
  - JWT layer: `IdTokenValidator`, `JwksKeyFetcher` and three helper functions (`decodeJwtClaims`, `extractFromClaims`, `extractSidFromClaims`).
  - Controller traits: `PermissionAuthorizerTrait` plus eight `Capability*Trait` (Guard, Authorizer, Param, FilterKeys, Fields, Binary, Context, `DocumentsControllerCapabilitiesTrait`).
  - Typed enums: `Capability`, `CapabilityAction`, `CapabilityMode`, `CapabilityPolicy`, `AuthPermissions`, `RoleLevel`, `PermissionEffect`, `EdgeSyncType`, and per-resource permission subject traits (Me / Policies / Roles / Services / Users).
  - Exception `IdTokenValidationException`.
  - Helper `casbinSafeSubject` (autoload `files`).
  - Validation rule `RoleNameRule`.
- Test suite under `tests/oihana/auth/` (12 PHP files): 148 tests, 210 assertions, all green under PHPUnit 12 strict mode.
- Bilingual user guides under `wiki/{fr,en}/` (9 pages each, ~1250 lines per language): `README`, `getting-started`, `auth` (architecture), `capabilities`, `field-level-gating`, `permissions`, `rules`, `error-handling`, `tips`.

### Changed

- `decodeJwtClaims` now delegates base64url decoding to `oihana\core\encoding\base64UrlDecode` instead of an inline `base64_decode( strtr( … ) )`. The decoder enforces a strict URL-safe alphabet (rejecting `+`, `/` and whitespace), which is the expected behaviour for compact-serialized JWTs.
