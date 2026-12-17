# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
`just release-prep` fills in each release section from the Conventional Commits on `main` (ADR 0013).

## [Unreleased]

## [0.1.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0) - 2026-12-18

### Added

- *(ui)* enrollment tokens and revoke on the Runners page ([#67](https://github.com/bahadirsahin/seraf/pull/67))
- *(ui)* read-only Runners page ([#63](https://github.com/bahadirsahin/seraf/pull/63))
- *(serafd)* back up online and restore with serafd backup and serafd restore ([#62](https://github.com/bahadirsahin/seraf/pull/62))
- *(serafd)* replace the master key with serafd rekey over control protocol v6 ([#59](https://github.com/bahadirsahin/seraf/pull/59))
- *(store)* back up online and restore into an empty volume ([#58](https://github.com/bahadirsahin/seraf/pull/58))
- *(store)* rotate the master key with a full rekey ([#56](https://github.com/bahadirsahin/seraf/pull/56))
- *(seraf)* support and document the CLI on macOS ([#51](https://github.com/bahadirsahin/seraf/pull/51))
- *(serafd)* manage operator accounts with serafd user over control protocol v5 ([#50](https://github.com/bahadirsahin/seraf/pull/50))
- *(image)* compile the admin UI into the serafd image; check default features in CI ([#49](https://github.com/bahadirsahin/seraf/pull/49))
- *(serafd)* serve the admin UI on its own socket with serve --ui ([#48](https://github.com/bahadirsahin/seraf/pull/48))
- *(seraf)* add the run and export commands ([#45](https://github.com/bahadirsahin/seraf/pull/45))
- *(seraf)* add the enroll, renew and unenroll commands ([#44](https://github.com/bahadirsahin/seraf/pull/44))
- *(cli)* add seraf ui to open the admin UI through an SSH tunnel ([#41](https://github.com/bahadirsahin/seraf/pull/41))
- *(seraf)* add the get, ls and status commands ([#40](https://github.com/bahadirsahin/seraf/pull/40))
- *(web)* design tokens, error summaries, confirmations and UI checks in CI ([#39](https://github.com/bahadirsahin/seraf/pull/39))
- *(serafd)* enroll, renew and unenroll runners ([#38](https://github.com/bahadirsahin/seraf/pull/38))
- *(serafd)* serve the runner API over mutual TLS ([#36](https://github.com/bahadirsahin/seraf/pull/36))
- *(serafd)* add the access commands on control protocol v4 ([#31](https://github.com/bahadirsahin/seraf/pull/31))
- *(store)* operator accounts and UI audit storage for seraf-auth ([#30](https://github.com/bahadirsahin/seraf/pull/30))
- *(serafd)* link seraf-pki and create the internal CA ([#29](https://github.com/bahadirsahin/seraf/pull/29))
- *(store)* add identities, access rules and MAC-protected access data ([#28](https://github.com/bahadirsahin/seraf/pull/28))
- *(web)* add the seraf-web admin UI shell behind the ui feature ([#27](https://github.com/bahadirsahin/seraf/pull/27))
- *(proto)* add the runner API protobufs and the seraf-proto crate ([#25](https://github.com/bahadirsahin/seraf/pull/25))
- *(auth)* add the seraf-auth crate for operator sign-in ([#24](https://github.com/bahadirsahin/seraf/pull/24))
- *(pki)* add the seraf-pki crate for the internal CA and enrollment ([#21](https://github.com/bahadirsahin/seraf/pull/21))
- *(server)* add var set, ls and rm commands ([#18](https://github.com/bahadirsahin/seraf/pull/18))
- *(server)* add recovery, passphrase and rotation commands ([#16](https://github.com/bahadirsahin/seraf/pull/16))
- *(store)* add the recovery key and the audit log ([#15](https://github.com/bahadirsahin/seraf/pull/15))
- *(server)* add serve, init, unseal, seal, status and health commands ([#11](https://github.com/bahadirsahin/seraf/pull/11))
- *(store)* add encrypted variables with scopes and versions ([#10](https://github.com/bahadirsahin/seraf/pull/10))
- *(store)* add the keystore and database layer ([#9](https://github.com/bahadirsahin/seraf/pull/9))

### Fixed

- *(serafd)* name the slug rule for --repo and --env, and drop the v0.2.0 UI note ([#72](https://github.com/bahadirsahin/seraf/pull/72))
- *(release)* run.sh deploy names init as the next step on a new volume ([#71](https://github.com/bahadirsahin/seraf/pull/71))
- *(serafd)* say what to do next in the M1 error messages ([#46](https://github.com/bahadirsahin/seraf/pull/46))
- *(release)* let run.sh deploy pass the server names ([#42](https://github.com/bahadirsahin/seraf/pull/42))

### Other

- *(release)* release-prep refuses releases release-plz cannot see ([#75](https://github.com/bahadirsahin/seraf/pull/75))
- *(ui)* match the removed M2 placeholder exactly ([#70](https://github.com/bahadirsahin/seraf/pull/70))
- *(docker)* re-pin the Rust builder image to its current digest ([#60](https://github.com/bahadirsahin/seraf/pull/60))
- *(serafd)* wait for the UI accept loop before socket checks ([#57](https://github.com/bahadirsahin/seraf/pull/57))
- rename variable scopes to global, repository and environment ([#17](https://github.com/bahadirsahin/seraf/pull/17))
- initial project scaffold ([#1](https://github.com/bahadirsahin/seraf/pull/1))

## [0.1.0-rc.2](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0-rc.2) - 2026-12-17

### Added

- *(ui)* enrollment tokens and revoke on the Runners page ([#67](https://github.com/bahadirsahin/seraf/pull/67))
- *(ui)* read-only Runners page ([#63](https://github.com/bahadirsahin/seraf/pull/63))

### Fixed

- *(serafd)* name the slug rule for --repo and --env, and drop the v0.2.0 UI note ([#72](https://github.com/bahadirsahin/seraf/pull/72))
- *(release)* run.sh deploy names init as the next step on a new volume ([#71](https://github.com/bahadirsahin/seraf/pull/71))

### Other

- *(ui)* match the removed M2 placeholder exactly ([#70](https://github.com/bahadirsahin/seraf/pull/70))

## [0.1.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0-rc.1) - 2026-12-17

### Added

- *(serafd)* back up online and restore with serafd backup and serafd restore ([#62](https://github.com/bahadirsahin/seraf/pull/62))
- *(serafd)* replace the master key with serafd rekey over control protocol v6 ([#59](https://github.com/bahadirsahin/seraf/pull/59))
- *(store)* back up online and restore into an empty volume ([#58](https://github.com/bahadirsahin/seraf/pull/58))
- *(store)* rotate the master key with a full rekey ([#56](https://github.com/bahadirsahin/seraf/pull/56))
- *(seraf)* support and document the CLI on macOS ([#51](https://github.com/bahadirsahin/seraf/pull/51))
- *(serafd)* manage operator accounts with serafd user over control protocol v5 ([#50](https://github.com/bahadirsahin/seraf/pull/50))
- *(image)* compile the admin UI into the serafd image; check default features in CI ([#49](https://github.com/bahadirsahin/seraf/pull/49))
- *(serafd)* serve the admin UI on its own socket with serve --ui ([#48](https://github.com/bahadirsahin/seraf/pull/48))
- *(seraf)* add the run and export commands ([#45](https://github.com/bahadirsahin/seraf/pull/45))
- *(seraf)* add the enroll, renew and unenroll commands ([#44](https://github.com/bahadirsahin/seraf/pull/44))
- *(cli)* add seraf ui to open the admin UI through an SSH tunnel ([#41](https://github.com/bahadirsahin/seraf/pull/41))
- *(seraf)* add the get, ls and status commands ([#40](https://github.com/bahadirsahin/seraf/pull/40))
- *(web)* design tokens, error summaries, confirmations and UI checks in CI ([#39](https://github.com/bahadirsahin/seraf/pull/39))
- *(serafd)* enroll, renew and unenroll runners ([#38](https://github.com/bahadirsahin/seraf/pull/38))
- *(serafd)* serve the runner API over mutual TLS ([#36](https://github.com/bahadirsahin/seraf/pull/36))
- *(serafd)* add the access commands on control protocol v4 ([#31](https://github.com/bahadirsahin/seraf/pull/31))
- *(store)* operator accounts and UI audit storage for seraf-auth ([#30](https://github.com/bahadirsahin/seraf/pull/30))
- *(serafd)* link seraf-pki and create the internal CA ([#29](https://github.com/bahadirsahin/seraf/pull/29))
- *(store)* add identities, access rules and MAC-protected access data ([#28](https://github.com/bahadirsahin/seraf/pull/28))
- *(web)* add the seraf-web admin UI shell behind the ui feature ([#27](https://github.com/bahadirsahin/seraf/pull/27))
- *(proto)* add the runner API protobufs and the seraf-proto crate ([#25](https://github.com/bahadirsahin/seraf/pull/25))
- *(auth)* add the seraf-auth crate for operator sign-in ([#24](https://github.com/bahadirsahin/seraf/pull/24))
- *(pki)* add the seraf-pki crate for the internal CA and enrollment ([#21](https://github.com/bahadirsahin/seraf/pull/21))
- *(server)* add var set, ls and rm commands ([#18](https://github.com/bahadirsahin/seraf/pull/18))
- *(server)* add recovery, passphrase and rotation commands ([#16](https://github.com/bahadirsahin/seraf/pull/16))
- *(store)* add the recovery key and the audit log ([#15](https://github.com/bahadirsahin/seraf/pull/15))
- *(server)* add serve, init, unseal, seal, status and health commands ([#11](https://github.com/bahadirsahin/seraf/pull/11))
- *(store)* add encrypted variables with scopes and versions ([#10](https://github.com/bahadirsahin/seraf/pull/10))
- *(store)* add the keystore and database layer ([#9](https://github.com/bahadirsahin/seraf/pull/9))

### Fixed

- *(serafd)* say what to do next in the M1 error messages ([#46](https://github.com/bahadirsahin/seraf/pull/46))
- *(release)* let run.sh deploy pass the server names ([#42](https://github.com/bahadirsahin/seraf/pull/42))

### Other

- *(docker)* re-pin the Rust builder image to its current digest ([#60](https://github.com/bahadirsahin/seraf/pull/60))
- *(serafd)* wait for the UI accept loop before socket checks ([#57](https://github.com/bahadirsahin/seraf/pull/57))
- rename variable scopes to global, repository and environment ([#17](https://github.com/bahadirsahin/seraf/pull/17))
- initial project scaffold ([#1](https://github.com/bahadirsahin/seraf/pull/1))

