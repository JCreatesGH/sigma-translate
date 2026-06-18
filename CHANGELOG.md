# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/) and [SemVer](https://semver.org/).

## [0.2.0]

### Added
- `|all` list modifier — `field|contains|all: [a, b]` ANDs the values (a *and* b)
  instead of the default OR.
- Numeric comparison modifiers `|lt`, `|lte`, `|gt`, `|gte`, emitted in each
  backend's idiom (`Count>=3`, `Count >= 3`, `Count:>=3`).

### Fixed
- `field: null` now compiles to a proper field-absent check per backend
  (`NOT field="*"`, `isnull(field)`, `isNull(field)`, `NOT field:*`) instead of
  the literal string `"None"`.

## [0.1.0]

### Added
- Compile a Sigma detection rule into Splunk SPL, Microsoft KQL, Dynatrace DQL,
  and Elasticsearch/Lucene.
- Selection/condition handling including `1 of …` / `all of …` quantifiers, and
  a `sigmatrans` CLI (`--backend`, `--all`).
