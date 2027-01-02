# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.147](https://github.com/structured-id/sid/compare/v0.2.146...v0.2.147) - 2027-01-02

### Fixed

- *(ui)* save enrollment policy while lists load ([#1374](https://github.com/structured-id/sid/pull/1374))
- *(authn)* release the store on close ([#1375](https://github.com/structured-id/sid/pull/1375))

## [0.2.146](https://github.com/structured-id/sid/compare/v0.2.145...v0.2.146) - 2027-01-02

### Added

- connect mail by provider and deliver invitations ([#1370](https://github.com/structured-id/sid/pull/1370))

### Fixed

- *(ui)* ship invitation pages in both images ([#1373](https://github.com/structured-id/sid/pull/1373))

## [0.2.145](https://github.com/structured-id/sid/compare/v0.2.144...v0.2.145) - 2027-01-01

### Fixed

- *(storage)* prepare audit partitions by date ([#1367](https://github.com/structured-id/sid/pull/1367))

## [0.2.144](https://github.com/structured-id/sid/compare/v0.2.143...v0.2.144) - 2026-12-31

### Other

- update Cargo.lock dependencies
- update Cargo.toml dependencies
- *(deps)* bump the cargo group with 4 updates ([#1364](https://github.com/structured-id/sid/pull/1364))

## [0.2.143](https://github.com/structured-id/sid/compare/v0.2.142...v0.2.143) - 2026-12-31

### Fixed

- *(authn)* account a password sign-in at one point of the ceremony ([#1362](https://github.com/structured-id/sid/pull/1362))

## [0.2.142](https://github.com/structured-id/sid/compare/v0.2.141...v0.2.142) - 2026-12-30

### Fixed

- *(ui)* ship pages that read typed event and site ids ([#1360](https://github.com/structured-id/sid/pull/1360))

### Other

- *(federation)* type site and anomaly event ids ([#1355](https://github.com/structured-id/sid/pull/1355))
- update Cargo.lock dependencies
- update Cargo.toml dependencies

## [0.2.141](https://github.com/structured-id/sid/compare/v0.2.140...v0.2.141) - 2026-12-30

### Fixed

- *(api)* send challenges and addresses as bytes ([#1350](https://github.com/structured-id/sid/pull/1350))

### Other

- *(passwords)* keep the reset digest as bytes ([#1353](https://github.com/structured-id/sid/pull/1353))

## [0.2.140](https://github.com/structured-id/sid/compare/v0.2.139...v0.2.140) - 2026-12-30

### Fixed

- *(auth)* name the owed step at passkey start ([#1343](https://github.com/structured-id/sid/pull/1343))
- *(storage)* lock removed role assignments first ([#1340](https://github.com/structured-id/sid/pull/1340))

### Other

- *(storage)* key ceremony state by typed values ([#1347](https://github.com/structured-id/sid/pull/1347))
- *(storage)* write durable work only when there is some ([#1345](https://github.com/structured-id/sid/pull/1345))

## [0.2.139](https://github.com/structured-id/sid/compare/v0.2.138...v0.2.139) - 2026-12-29

### Added

- *(server)* run without passkey settings ([#1327](https://github.com/structured-id/sid/pull/1327))

### Fixed

- *(ui)* reach the passkey a returning account owes ([#1338](https://github.com/structured-id/sid/pull/1338))
- *(sign-in)* ask a returning account's passkey ([#1336](https://github.com/structured-id/sid/pull/1336))
- *(authn)* refuse credentials to a received identity ([#1334](https://github.com/structured-id/sid/pull/1334))
- *(identity)* leave removed credentials out of the listing ([#1332](https://github.com/structured-id/sid/pull/1332))
- *(ui)* repeat a passkey step whose answer was lost ([#1330](https://github.com/structured-id/sid/pull/1330))

## [0.2.138](https://github.com/structured-id/sid/compare/v0.2.137...v0.2.138) - 2026-12-29

### Fixed

- *(http)* let slow RPCs answer over HTTP ([#1325](https://github.com/structured-id/sid/pull/1325))

## [0.2.137](https://github.com/structured-id/sid/compare/v0.2.136...v0.2.137) - 2026-12-29

### Fixed

- *(ui)* ship the console's own-application setting ([#1321](https://github.com/structured-id/sid/pull/1321))

## [0.2.136](https://github.com/structured-id/sid/compare/v0.2.135...v0.2.136) - 2026-12-29

### Added

- *(oauth)* read own applications without consent ([#1318](https://github.com/structured-id/sid/pull/1318))

## [0.2.135](https://github.com/structured-id/sid/compare/v0.2.134...v0.2.135) - 2026-12-29

### Other

- *(deps)* move CoordiNode to 0.21 ([#1315](https://github.com/structured-id/sid/pull/1315))
- update Cargo.lock dependencies

## [0.2.134](https://github.com/structured-id/sid/compare/v0.2.133...v0.2.134) - 2026-12-29

### Fixed

- *(storage)* let starters of one organization agree ([#1312](https://github.com/structured-id/sid/pull/1312))

## [0.2.133](https://github.com/structured-id/sid/compare/v0.2.132...v0.2.133) - 2026-12-29

### Fixed

- *(authn)* wait for a loaded issuer to answer ([#1307](https://github.com/structured-id/sid/pull/1307))

## [0.2.132](https://github.com/structured-id/sid/compare/v0.2.131...v0.2.132) - 2026-12-29

### Fixed

- *(authz)* end a role assignment at its expiry ([#1304](https://github.com/structured-id/sid/pull/1304))

## [0.2.131](https://github.com/structured-id/sid/compare/v0.2.130...v0.2.131) - 2026-12-28

### Fixed

- *(server)* serve service methods under an issuer path ([#1301](https://github.com/structured-id/sid/pull/1301))

## [0.2.130](https://github.com/structured-id/sid/compare/v0.2.129...v0.2.130) - 2026-12-28

### Other

- *(test)* link the server into six test suites ([#1299](https://github.com/structured-id/sid/pull/1299))
- update Cargo.toml dependencies

## [0.2.129](https://github.com/structured-id/sid/compare/v0.2.128...v0.2.129) - 2026-12-27

### Added

- *(storage)* replace resource access when expected ([#1287](https://github.com/structured-id/sid/pull/1287))

## [0.2.128](https://github.com/structured-id/sid/compare/v0.2.127...v0.2.128) - 2026-12-27

### Fixed

- *(authz)* say why a policy text was refused ([#1284](https://github.com/structured-id/sid/pull/1284))

## [0.2.127](https://github.com/structured-id/sid/compare/v0.2.126...v0.2.127) - 2026-12-27

### Added

- *(authz)* list the wider policies a scope is under ([#1281](https://github.com/structured-id/sid/pull/1281))

## [0.2.126](https://github.com/structured-id/sid/compare/v0.2.125...v0.2.126) - 2026-12-27

### Fixed

- *(authz)* take a policy's effect from its text ([#1278](https://github.com/structured-id/sid/pull/1278))

## [0.2.125](https://github.com/structured-id/sid/compare/v0.2.124...v0.2.125) - 2026-12-27

### Added

- *(storage)* read several profiles in one batch ([#1275](https://github.com/structured-id/sid/pull/1275))

## [0.2.124](https://github.com/structured-id/sid/compare/v0.2.123...v0.2.124) - 2026-12-27

### Fixed

- *(authn)* answer an unread completion, not a refusal ([#1272](https://github.com/structured-id/sid/pull/1272))

## [0.2.123](https://github.com/structured-id/sid/compare/v0.2.122...v0.2.123) - 2026-12-27

### Added

- *(federation)* ask the platform for invitations ([#1269](https://github.com/structured-id/sid/pull/1269))

### Other

- update Cargo.lock dependencies

## [0.2.122](https://github.com/structured-id/sid/compare/v0.2.121...v0.2.122) - 2026-12-27

### Added

- *(federation)* call other installations over native gRPC ([#1266](https://github.com/structured-id/sid/pull/1266))

### Other

- update Cargo.lock dependencies

## [0.2.121](https://github.com/structured-id/sid/compare/v0.2.120...v0.2.121) - 2026-12-26

### Added

- *(projects)* replace a client's secret and a site's admission ([#1264](https://github.com/structured-id/sid/pull/1264))

### Other

- *(deps)* move CoordiNode to 0.20 ([#1261](https://github.com/structured-id/sid/pull/1261))
- update Cargo.lock dependencies

## [0.2.120](https://github.com/structured-id/sid/compare/v0.2.119...v0.2.120) - 2026-12-26

### Fixed

- *(auth)* finish owed factors for host page returns ([#1258](https://github.com/structured-id/sid/pull/1258))

## [0.2.119](https://github.com/structured-id/sid/compare/v0.2.118...v0.2.119) - 2026-12-26

### Fixed

- *(ui)* name the details approved before at consent ([#1256](https://github.com/structured-id/sid/pull/1256))
- *(oauth)* decide a client apart from the disclosure ([#1254](https://github.com/structured-id/sid/pull/1254))
- *(disclosure)* end approvals with their holder ([#1251](https://github.com/structured-id/sid/pull/1251))

## [0.2.118](https://github.com/structured-id/sid/compare/v0.2.117...v0.2.118) - 2026-12-26

### Fixed

- *(server)* publish enabled host methods declared for gRPC only ([#1248](https://github.com/structured-id/sid/pull/1248))

## [0.2.117](https://github.com/structured-id/sid/compare/v0.2.116...v0.2.117) - 2026-12-26

### Fixed

- *(auth)* end started sign-ins with revoked access ([#1246](https://github.com/structured-id/sid/pull/1246))
- *(storage)* end issued links on access revocation ([#1243](https://github.com/structured-id/sid/pull/1243))

## [0.2.116](https://github.com/structured-id/sid/compare/v0.2.115...v0.2.116) - 2026-12-25

### Fixed

- *(ui)* return console sign-ins to the opened page ([#1240](https://github.com/structured-id/sid/pull/1240))

## [0.2.115](https://github.com/structured-id/sid/compare/v0.2.114...v0.2.115) - 2026-12-25

### Added

- *(core)* catalogue the work agreement fact ([#1238](https://github.com/structured-id/sid/pull/1238))
- *(storage)* release access in a host transaction ([#1235](https://github.com/structured-id/sid/pull/1235))

## [0.2.114](https://github.com/structured-id/sid/compare/v0.2.113...v0.2.114) - 2026-12-25

### Fixed

- *(federation)* one record per issuing authority ([#1232](https://github.com/structured-id/sid/pull/1232))

## [0.2.113](https://github.com/structured-id/sid/compare/v0.2.112...v0.2.113) - 2026-12-25

### Fixed

- *(identity)* treat an empty name as no value ([#1229](https://github.com/structured-id/sid/pull/1229))

## [0.2.112](https://github.com/structured-id/sid/compare/v0.2.111...v0.2.112) - 2026-12-25

### Other

- *(deps)* move the CoordiNode crates to 0.19 ([#1226](https://github.com/structured-id/sid/pull/1226))
- update Cargo.lock dependencies

## [0.2.111](https://github.com/structured-id/sid/compare/v0.2.110...v0.2.111) - 2026-12-25

### Fixed

- *(authn)* keep each issuer's session in its own cookie ([#1223](https://github.com/structured-id/sid/pull/1223))

## [0.2.110](https://github.com/structured-id/sid/compare/v0.2.109...v0.2.110) - 2026-12-25

### Other

- update Cargo.lock dependencies

## [0.2.109](https://github.com/structured-id/sid/compare/v0.2.108...v0.2.109) - 2026-12-24

### Fixed

- *(federation)* keep the later signed platform CA set ([#1216](https://github.com/structured-id/sid/pull/1216))

## [0.2.108](https://github.com/structured-id/sid/compare/v0.2.107...v0.2.108) - 2026-12-24

### Other

- *(sid)* complete a site recovery through open ([#1213](https://github.com/structured-id/sid/pull/1213))

## [0.2.107](https://github.com/structured-id/sid/compare/v0.2.106...v0.2.107) - 2026-12-24

### Fixed

- *(federation)* accept a list issued while it is read ([#1210](https://github.com/structured-id/sid/pull/1210))

## [0.2.106](https://github.com/structured-id/sid/compare/v0.2.105...v0.2.106) - 2026-12-24

### Added

- *(federation)* add sites and check kept identity data ([#1207](https://github.com/structured-id/sid/pull/1207))

## [0.2.105](https://github.com/structured-id/sid/compare/v0.2.104...v0.2.105) - 2026-12-23

### Added

- *(authn)* locate clients in a bundled database ([#1201](https://github.com/structured-id/sid/pull/1201))

## [0.2.104](https://github.com/structured-id/sid/compare/v0.2.103...v0.2.104) - 2026-12-23

### Fixed

- *(federation)* drop the installation and the recipient from the Binding Passport ([#1198](https://github.com/structured-id/sid/pull/1198))

## [0.2.103](https://github.com/structured-id/sid/compare/v0.2.102...v0.2.103) - 2026-12-23

### Fixed

- *(federation)* read the issuer's status where its site publishes ([#1196](https://github.com/structured-id/sid/pull/1196))

## [0.2.102](https://github.com/structured-id/sid/compare/v0.2.101...v0.2.102) - 2026-12-22

### Fixed

- *(packaging)* ship the console that confirms recovered settings ([#1194](https://github.com/structured-id/sid/pull/1194))

## [0.2.101](https://github.com/structured-id/sid/compare/v0.2.100...v0.2.101) - 2026-12-22

### Added

- *(federation)* recover a registered site on an empty installation ([#1191](https://github.com/structured-id/sid/pull/1191))

## [0.2.100](https://github.com/structured-id/sid/compare/v0.2.99...v0.2.100) - 2026-12-22

### Fixed

- *(oidc)* sign in at the request's issuer and show account sources ([#1188](https://github.com/structured-id/sid/pull/1188))

## [0.2.99](https://github.com/structured-id/sid/compare/v0.2.98...v0.2.99) - 2026-12-22

### Added

- *(admin)* refuse stale login settings changes and keep local source names ([#1185](https://github.com/structured-id/sid/pull/1185))

## [0.2.98](https://github.com/structured-id/sid/compare/v0.2.97...v0.2.98) - 2026-12-22

### Fixed

- *(fed)* assign the development field attestation purpose ([#1182](https://github.com/structured-id/sid/pull/1182))

## [0.2.97](https://github.com/structured-id/sid/compare/v0.2.96...v0.2.97) - 2026-12-22

### Fixed

- let a host page read the issuer session and route recipient issuers beside the installation's ([#1180](https://github.com/structured-id/sid/pull/1180))

## [0.2.96](https://github.com/structured-id/sid/compare/v0.2.95...v0.2.96) - 2026-12-21

### Added

- *(serve)* publish a host's enabled console API on its issuer path ([#1178](https://github.com/structured-id/sid/pull/1178))

### Fixed

- *(federation)* offer an administrator's entry connection ([#1175](https://github.com/structured-id/sid/pull/1175))
- *(authn)* plan a TOTP enrollment from the credentials its host reads ([#1177](https://github.com/structured-id/sid/pull/1177))

### Other

- *(deps)* move CoordiNode to 0.18 ([#1179](https://github.com/structured-id/sid/pull/1179))
- update Cargo.lock dependencies

## [0.2.95](https://github.com/structured-id/sid/compare/v0.2.94...v0.2.95) - 2026-12-21

### Added

- *(federation)* refer a sign-in to the answer a site already holds ([#1169](https://github.com/structured-id/sid/pull/1169))
- *(oauth)* present a field confirmation without its value to a site ([#1161](https://github.com/structured-id/sid/pull/1161))
- *(storage)* keep field evidence with its approved disclosure ([#1159](https://github.com/structured-id/sid/pull/1159))
- *(account)* confirm an email contact with a code ([#1157](https://github.com/structured-id/sid/pull/1157))
- *(storage)* one approved disclosure per Binding, committed by its evidence owner ([#1152](https://github.com/structured-id/sid/pull/1152))
- *(authn)* seal a code's mailbox and count requests by a limit key ([#1163](https://github.com/structured-id/sid/pull/1163))

### Fixed

- *(engine)* keep the code mail handler on the facade ([#1167](https://github.com/structured-id/sid/pull/1167))

### Other

- *(ui)* build the applications from ui-admin-v0.12.0 ([#1171](https://github.com/structured-id/sid/pull/1171))
- *(authn)* mail codes from sid-authn ([#1165](https://github.com/structured-id/sid/pull/1165))
- update Cargo.lock dependencies
- *(core)* remove the unused enterprise registration model ([#1173](https://github.com/structured-id/sid/pull/1173))

## [0.2.94](https://github.com/structured-id/sid/compare/v0.2.93...v0.2.94) - 2026-12-18

### Other

- update Cargo.lock dependencies
- update Cargo.toml dependencies

## [0.2.93](https://github.com/structured-id/sid/compare/v0.2.92...v0.2.93) - 2026-12-17

### Fixed

- *(sign-in)* one decision for each part of a browser sign-in ([#1145](https://github.com/structured-id/sid/pull/1145))

## [0.2.92](https://github.com/structured-id/sid/compare/v0.2.91...v0.2.92) - 2026-12-16

### Added

- *(authn)* require a passkey and register it within the pending sign-in ([#1125](https://github.com/structured-id/sid/pull/1125))
- *(authn)* sign ID tokens with RS256 as agreed at client registration ([#1123](https://github.com/structured-id/sid/pull/1123))

### Fixed

- *(oauth)* shared issuer paths aligned with their contracts ([#1139](https://github.com/structured-id/sid/pull/1139))
- passkey sign-in reveals nothing at start and the prompt follows the policy ([#1121](https://github.com/structured-id/sid/pull/1121))
- *(authn)* bind WebAuthn ceremonies to their origin and RP ID ([#1119](https://github.com/structured-id/sid/pull/1119))
- *(server)* serve MachineUserService ([#1116](https://github.com/structured-id/sid/pull/1116))

### Other

- *(oauth)* one sequence for issuer resources, link mail and client management ([#1143](https://github.com/structured-id/sid/pull/1143))
- *(oauth)* one sequence for the token endpoint's common decisions ([#1141](https://github.com/structured-id/sid/pull/1141))
- *(oauth)* shared resource reconciliation, authorize form and client view ([#1133](https://github.com/structured-id/sid/pull/1133))
- *(oauth)* one UserInfo path over the issuer's subject source ([#1131](https://github.com/structured-id/sid/pull/1131))
- *(oauth)* one implementation of provider documents ([#1127](https://github.com/structured-id/sid/pull/1127))
- *(oauth)* shared ID token agreement, secret check and revoked grant ([#1135](https://github.com/structured-id/sid/pull/1135))
- *(authn)* one link and outcome for authentication mail ([#1129](https://github.com/structured-id/sid/pull/1129))
- *(access)* shared reading of served methods' maintenance purposes ([#1137](https://github.com/structured-id/sid/pull/1137))

## [0.2.91](https://github.com/structured-id/sid/compare/v0.2.90...v0.2.91) - 2026-12-14

### Added

- *(federation)* invite a visitor to register with the platform ([#1111](https://github.com/structured-id/sid/pull/1111))

## [0.2.90](https://github.com/structured-id/sid/compare/v0.2.89...v0.2.90) - 2026-12-14

### Added

- *(storage)* serve a CE installation from a CoordiNode server ([#1108](https://github.com/structured-id/sid/pull/1108))

## [0.2.89](https://github.com/structured-id/sid/compare/v0.2.88...v0.2.89) - 2026-12-14

### Added

- *(storage)* record the holder of the maintenance revision ([#1104](https://github.com/structured-id/sid/pull/1104))

### Other

- update Cargo.lock dependencies
- *(deps)* move the CoordiNode crates to 0.14 ([#1107](https://github.com/structured-id/sid/pull/1107))

## [0.2.88](https://github.com/structured-id/sid/compare/v0.2.87...v0.2.88) - 2026-12-12

### Added

- *(admin)* serve the session service with exact counts ([#1092](https://github.com/structured-id/sid/pull/1092))

### Fixed

- *(identity)* end a device's sessions when it is removed ([#1098](https://github.com/structured-id/sid/pull/1098))
- *(identity)* make profile revocation terminal, retriable and audited ([#1100](https://github.com/structured-id/sid/pull/1100))

### Other

- *(auth)* continue a CAPTCHA across replicas ([#1101](https://github.com/structured-id/sid/pull/1101))
- *(engine)* leave installation work obligations to the host ([#1097](https://github.com/structured-id/sid/pull/1097))

## [0.2.87](https://github.com/structured-id/sid/compare/v0.2.86...v0.2.87) - 2026-12-12

### Fixed

- *(identity)* keep a revoked profile revoked ([#1089](https://github.com/structured-id/sid/pull/1089))

### Other

- *(server)* check the client address over every served transport ([#1086](https://github.com/structured-id/sid/pull/1086))

## [0.2.86](https://github.com/structured-id/sid/compare/v0.2.85...v0.2.86) - 2026-12-11

### Fixed

- *(events)* end event streams with their authority, budget and server ([#1083](https://github.com/structured-id/sid/pull/1083))

## [0.2.85](https://github.com/structured-id/sid/compare/v0.2.84...v0.2.85) - 2026-12-11

### Other

- one owner per issued subject and named checks for incoming users ([#1080](https://github.com/structured-id/sid/pull/1080))

## [0.2.84](https://github.com/structured-id/sid/compare/v0.2.83...v0.2.84) - 2026-12-11

### Fixed

- *(infra)* refuse form bodies on message-bound HTTP routes ([#1077](https://github.com/structured-id/sid/pull/1077))

### Other

- update Cargo.lock dependencies

## [0.2.83](https://github.com/structured-id/sid/compare/v0.2.82...v0.2.83) - 2026-12-11

### Fixed

- *(authn)* read the browser session context with post ([#1070](https://github.com/structured-id/sid/pull/1070))

### Other

- watch the console page and open a magic link once across replicas ([#1075](https://github.com/structured-id/sid/pull/1075))
- *(authn)* cover switched subject, hostile names and both UI compositions ([#1073](https://github.com/structured-id/sid/pull/1073))

## [0.2.82](https://github.com/structured-id/sid/compare/v0.2.81...v0.2.82) - 2026-12-11

### Other

- *(image)* build the account ui from ui-profile-v0.8.0 ([#1065](https://github.com/structured-id/sid/pull/1065))

## [0.2.81](https://github.com/structured-id/sid/compare/v0.2.80...v0.2.81) - 2026-12-11

### Fixed

- *(consent)* a delayed approval never undoes a later disconnect ([#1061](https://github.com/structured-id/sid/pull/1061))
- *(consent)* refuse an approval for a disabled client at commit ([#1058](https://github.com/structured-id/sid/pull/1058))

## [0.2.80](https://github.com/structured-id/sid/compare/v0.2.79...v0.2.80) - 2026-12-10

### Fixed

- *(sign-in)* complete an own return's missing factor at its issuer ([#1053](https://github.com/structured-id/sid/pull/1053))

## [0.2.79](https://github.com/structured-id/sid/compare/v0.2.78...v0.2.79) - 2026-12-10

### Added

- *(work)* report the installation Work holder to the host's platform ([#1047](https://github.com/structured-id/sid/pull/1047))

### Fixed

- *(authn)* never regenerate a lost history key ([#1051](https://github.com/structured-id/sid/pull/1051))
- *(route)* a hosted site's account application exchanges its own cookies ([#1043](https://github.com/structured-id/sid/pull/1043))
- *(storage)* concurrent CoordiNode audit appends land in turn ([#1045](https://github.com/structured-id/sid/pull/1045))

### Other

- update Cargo.lock dependencies
- update Cargo.toml dependencies

## [0.2.78](https://github.com/structured-id/sid/compare/v0.2.77...v0.2.78) - 2026-12-10

### Added

- *(ui)* serve the account application under an issuer path ([#1041](https://github.com/structured-id/sid/pull/1041))
- *(authn)* admitted sign-in branches and console continuation ([#1039](https://github.com/structured-id/sid/pull/1039))
- *(admin)* create a hosted installation's local Work ([#1028](https://github.com/structured-id/sid/pull/1028))
- *(federation)* let a host enroll the site it provisions ([#1027](https://github.com/structured-id/sid/pull/1027))
- *(ui)* let a hosted site serve and sign in its console ([#1021](https://github.com/structured-id/sid/pull/1021))
- *(server)* let a host enable first-factor enrollment ([#1017](https://github.com/structured-id/sid/pull/1017))
- *(registration)* enroll the first factor of an assigned account ([#1015](https://github.com/structured-id/sid/pull/1015))
- *(server)* build the process-wide parts once with their refresh ([#1009](https://github.com/structured-id/sid/pull/1009))
- *(storage)* let a host ask whether any work is due ([#1030](https://github.com/structured-id/sid/pull/1030))
- *(registration)* read an enrollment context's CSRF for its page ([#1019](https://github.com/structured-id/sid/pull/1019))

### Fixed

- *(serve)* publish the operation period under an issuer path ([#1035](https://github.com/structured-id/sid/pull/1035))
- *(server)* take a hosted call on its host's connection ([#1032](https://github.com/structured-id/sid/pull/1032))
- *(server)* give each refresh group its own lease ([#1011](https://github.com/structured-id/sid/pull/1011))
- *(storage)* keep a prepared export with its job in the store ([#1005](https://github.com/structured-id/sid/pull/1005))
- *(server)* leave a host store's audit partitions to the host ([#1003](https://github.com/structured-id/sid/pull/1003))
- *(server)* read hosted installation settings, never migrate host store ([#999](https://github.com/structured-id/sid/pull/999))
- *(core)* catalogue the hosted site placement fact ([#1013](https://github.com/structured-id/sid/pull/1013))
- *(storage)* lease job locks instead of holding pool connections ([#1001](https://github.com/structured-id/sid/pull/1001))
- *(storage)* randomize CoordiNode conflict retry pauses ([#1007](https://github.com/structured-id/sid/pull/1007))
- *(storage)* let a maintenance transition take its turn ([#994](https://github.com/structured-id/sid/pull/994))
- *(login)* admit Personal Profiles on hosted site creation ([#1024](https://github.com/structured-id/sid/pull/1024))

### Other

- *(server)* compose an installation from host settings and storage ([#997](https://github.com/structured-id/sid/pull/997))
- *(consent)* never approve an undeliverable attestation ([#989](https://github.com/structured-id/sid/pull/989))
- *(oidc)* openid alone discloses no Profile field in tokens ([#986](https://github.com/structured-id/sid/pull/986))
- update Cargo.lock dependencies
- *(deps)* take CoordiNode 0.13 ([#1033](https://github.com/structured-id/sid/pull/1033))
- *(storage)* name the suites of isolated installations ([#995](https://github.com/structured-id/sid/pull/995))

## [0.2.77](https://github.com/structured-id/sid/compare/v0.2.76...v0.2.77) - 2026-12-07

### Added

- *(keys)* admit a managing service to signing keys ([#982](https://github.com/structured-id/sid/pull/982))
- *(issuer)* rotate an issuer's signing key ahead of use ([#980](https://github.com/structured-id/sid/pull/980))
- *(keys)* wrap the installation DEK under a rotatable KEK ([#978](https://github.com/structured-id/sid/pull/978))
- *(authn)* site reports of local application sessions ([#974](https://github.com/structured-id/sid/pull/974))

### Other

- *(subject)* check the subject on every step of a foreign sign-in ([#984](https://github.com/structured-id/sid/pull/984))
- *(authn)* share the application-session report and listing ([#976](https://github.com/structured-id/sid/pull/976))
- update Cargo.lock dependencies
- *(ui-host)* sign out across replicas with the issuer stopped ([#971](https://github.com/structured-id/sid/pull/971))

## [0.2.76](https://github.com/structured-id/sid/compare/v0.2.75...v0.2.76) - 2026-12-06

### Fixed

- *(federation)* agree racing provisionings of one authority ([#968](https://github.com/structured-id/sid/pull/968))

## [0.2.75](https://github.com/structured-id/sid/compare/v0.2.74...v0.2.75) - 2026-12-06

### Added

- *(core)* an installation organization may have no proven domain ([#966](https://github.com/structured-id/sid/pull/966))
- *(authn)* seal the OPAQUE setup under the installation key ([#960](https://github.com/structured-id/sid/pull/960))
- *(storage)* apply the engine schema inside a host transaction ([#964](https://github.com/structured-id/sid/pull/964))

### Fixed

- *(storage)* resolve schema-isolated names in their schema only ([#962](https://github.com/structured-id/sid/pull/962))

### Other

- *(deps)* move to zkpp main with the code-point policies ([#923](https://github.com/structured-id/sid/pull/923))
- update Cargo.lock dependencies

## [0.2.74](https://github.com/structured-id/sid/compare/v0.2.73...v0.2.74) - 2026-12-05

### Added

- *(storage)* stored maintenance levels behind a commit barrier and the serving guard ([#956](https://github.com/structured-id/sid/pull/956))

### Other

- update Cargo.lock dependencies
- *(migrate)* sign in with a passkey after a transfer ([#953](https://github.com/structured-id/sid/pull/953))

## [0.2.73](https://github.com/structured-id/sid/compare/v0.2.72...v0.2.73) - 2026-12-05

### Added

- *(authn)* keep the installation DEK across KEK rotation ([#950](https://github.com/structured-id/sid/pull/950))

## [0.2.72](https://github.com/structured-id/sid/compare/v0.2.71...v0.2.72) - 2026-12-05

### Added

- *(authn)* step a signed-in browser session up on the sign-in page ([#948](https://github.com/structured-id/sid/pull/948))
- *(projects)* register a client's logout endpoint ([#938](https://github.com/structured-id/sid/pull/938))

### Fixed

- *(route)* a recovery code completes a browser sign-in ([#944](https://github.com/structured-id/sid/pull/944))
- *(authn)* keep the received subject of an admitted external identity ([#935](https://github.com/structured-id/sid/pull/935))
- *(route)* a sign-in page enrolls its first factor ([#946](https://github.com/structured-id/sid/pull/946))

### Other

- *(sign-in)* a reset against a sign-in held before its commit ([#942](https://github.com/structured-id/sid/pull/942))
- *(password)* a failed reset commit changes nothing ([#940](https://github.com/structured-id/sid/pull/940))

## [0.2.71](https://github.com/structured-id/sid/compare/v0.2.70...v0.2.71) - 2026-12-04

### Added

- *(authn)* deliver registered logouts only to public endpoints ([#931](https://github.com/structured-id/sid/pull/931))
- *(projects)* set a client's back-channel logout retry budget ([#927](https://github.com/structured-id/sid/pull/927))

### Other

- *(packaging)* build the UI from ui-admin-v0.5.0 ([#933](https://github.com/structured-id/sid/pull/933))
- update Cargo.lock dependencies
- *(authn)* take the client registry for logout delivery ([#929](https://github.com/structured-id/sid/pull/929))
- *(deps)* bump the cargo group with 9 updates ([#924](https://github.com/structured-id/sid/pull/924))

## [0.2.70](https://github.com/structured-id/sid/compare/v0.2.69...v0.2.70) - 2026-12-03

### Added

- *(notify)* deliver web push to a browser subscription ([#917](https://github.com/structured-id/sid/pull/917))

### Fixed

- *(projects)* refuse a used-up registration token as unusable ([#920](https://github.com/structured-id/sid/pull/920))

### Other

- *(migrate)* restore a claimed installation's prepared work ([#922](https://github.com/structured-id/sid/pull/922))

## [0.2.69](https://github.com/structured-id/sid/compare/v0.2.68...v0.2.69) - 2026-12-02

### Other

- *(oidc)* select_account and an expired approved operation ([#915](https://github.com/structured-id/sid/pull/915))
- *(storage)* reset ends and fences old-password sign-ins ([#912](https://github.com/structured-id/sid/pull/912))

## [0.2.68](https://github.com/structured-id/sid/compare/v0.2.67...v0.2.68) - 2026-12-01

### Added

- *(projects)* manage claim mappings of a client role ([#909](https://github.com/structured-id/sid/pull/909))

## [0.2.67](https://github.com/structured-id/sid/compare/v0.2.66...v0.2.67) - 2026-12-01

### Other

- *(dcr)* make the redirect pattern rule public ([#906](https://github.com/structured-id/sid/pull/906))

## [0.2.66](https://github.com/structured-id/sid/compare/v0.2.65...v0.2.66) - 2026-12-01

### Other

- *(oauth)* share the client metadata codec ([#903](https://github.com/structured-id/sid/pull/903))

## [0.2.65](https://github.com/structured-id/sid/compare/v0.2.64...v0.2.65) - 2026-12-01

### Fixed

- *(oauth)* keep the administrative account at home ([#900](https://github.com/structured-id/sid/pull/900))

## [0.2.64](https://github.com/structured-id/sid/compare/v0.2.63...v0.2.64) - 2026-12-01

### Fixed

- *(authn)* read current administrator role for open tokens ([#898](https://github.com/structured-id/sid/pull/898))
- *(oauth)* answer an empty DPoP header as an invalid proof ([#896](https://github.com/structured-id/sid/pull/896))

### Other

- *(logout)* run the owed-logout restart scenario on PostgreSQL ([#894](https://github.com/structured-id/sid/pull/894))
- update Cargo.lock dependencies

## [0.2.63](https://github.com/structured-id/sid/compare/v0.2.62...v0.2.63) - 2026-11-30

### Fixed

- *(logout)* record only confirmed logouts, keep and replay failed ones ([#889](https://github.com/structured-id/sid/pull/889))

### Other

- *(recipes)* walk consent denial, reload and a second tab ([#891](https://github.com/structured-id/sid/pull/891))

## [0.2.62](https://github.com/structured-id/sid/compare/v0.2.61...v0.2.62) - 2026-11-30

### Added

- *(oauth)* per-client DPoP policy at the token endpoint ([#888](https://github.com/structured-id/sid/pull/888))
- *(notify)* deliver with a host's own customizations ([#885](https://github.com/structured-id/sid/pull/885))

### Fixed

- *(oauth)* end the grant when its refresh token is revoked ([#887](https://github.com/structured-id/sid/pull/887))
- *(token)* fail issuance on a mapping that breaks field ownership ([#886](https://github.com/structured-id/sid/pull/886))
- *(claim)* keep the claim's result and serve the site summary ([#883](https://github.com/structured-id/sid/pull/883))

## [0.2.61](https://github.com/structured-id/sid/compare/v0.2.60...v0.2.61) - 2026-11-29

### Added

- *(scim)* connectors change only what they manage ([#871](https://github.com/structured-id/sid/pull/871))

### Fixed

- *(ui)* ship the account application 0.2.1 ([#882](https://github.com/structured-id/sid/pull/882))

### Other

- update Cargo.lock dependencies
- update Cargo.toml dependencies

## [0.2.60](https://github.com/structured-id/sid/compare/v0.2.59...v0.2.60) - 2026-11-28

### Added

- *(scim)* externalId per provisioning client ([#859](https://github.com/structured-id/sid/pull/859))

### Fixed

- *(projects)* validate administrator-registered clients ([#866](https://github.com/structured-id/sid/pull/866))
- *(oauth)* match and validate redirect URIs per contract ([#864](https://github.com/structured-id/sid/pull/864))
- *(scim)* delete the user resource on DELETE ([#857](https://github.com/structured-id/sid/pull/857))
- *(oauth)* accept only a private-use native scheme ([#868](https://github.com/structured-id/sid/pull/868))

### Other

- *(oauth)* redirect URIs through authorize and token ([#870](https://github.com/structured-id/sid/pull/870))
- *(server)* walk the access rules of the served server ([#862](https://github.com/structured-id/sid/pull/862))

## [0.2.59](https://github.com/structured-id/sid/compare/v0.2.58...v0.2.59) - 2026-11-27

### Added

- *(server)* find the web UI at its default path ([#853](https://github.com/structured-id/sid/pull/853))

### Fixed

- *(storage)* hold more than one organization reference in CoordiNode ([#849](https://github.com/structured-id/sid/pull/849))
- *(ui-host)* say how to continue when a sign-in cannot complete ([#851](https://github.com/structured-id/sid/pull/851))

## [0.2.58](https://github.com/structured-id/sid/compare/v0.2.57...v0.2.58) - 2026-11-27

### Fixed

- *(ui-host)* enforce a content security policy ([#843](https://github.com/structured-id/sid/pull/843))

## [0.2.57](https://github.com/structured-id/sid/compare/v0.2.56...v0.2.57) - 2026-11-27

### Other

- *(proto)* the login policy value types stay types-only ([#840](https://github.com/structured-id/sid/pull/840))

## [0.2.56](https://github.com/structured-id/sid/compare/v0.2.55...v0.2.56) - 2026-11-27

### Fixed

- *(ui-host)* a 304 declares no length ([#835](https://github.com/structured-id/sid/pull/835))

## [0.2.55](https://github.com/structured-id/sid/compare/v0.2.54...v0.2.55) - 2026-11-27

### Fixed

- *(settings)* registration page admits what the installation admits ([#832](https://github.com/structured-id/sid/pull/832))

## [0.2.54](https://github.com/structured-id/sid/compare/v0.2.53...v0.2.54) - 2026-11-27

### Fixed

- *(ui-host)* weak entity tag for the configuration ([#829](https://github.com/structured-id/sid/pull/829))

## [0.2.53](https://github.com/structured-id/sid/compare/v0.2.52...v0.2.53) - 2026-11-26

### Fixed

- *(ui)* console saves the registration mode ([#827](https://github.com/structured-id/sid/pull/827))

### Other

- update Cargo.lock dependencies
- *(deps)* bump the cargo group with 7 updates ([#824](https://github.com/structured-id/sid/pull/824))
- update Cargo.toml dependencies

## [0.2.52](https://github.com/structured-id/sid/compare/v0.2.51...v0.2.52) - 2026-11-26

### Added

- *(ui)* console chooses the session domain ([#821](https://github.com/structured-id/sid/pull/821))

### Other

- *(oidc)* account survives a moved sign-in address ([#818](https://github.com/structured-id/sid/pull/818))

## [0.2.51](https://github.com/structured-id/sid/compare/v0.2.50...v0.2.51) - 2026-11-26

### Added

- *(ui)* account pages add a passkey ([#815](https://github.com/structured-id/sid/pull/815))

## [0.2.50](https://github.com/structured-id/sid/compare/v0.2.49...v0.2.50) - 2026-11-26

### Fixed

- *(server)* name the UI revision in the server package ([#811](https://github.com/structured-id/sid/pull/811))

## [0.2.49](https://github.com/structured-id/sid/compare/v0.2.48...v0.2.49) - 2026-11-25

### Added

- *(server)* serve the public UI settings from the engine ([#805](https://github.com/structured-id/sid/pull/805))

## [0.2.48](https://github.com/structured-id/sid/compare/v0.2.47...v0.2.48) - 2026-11-25

### Added

- *(ui-host)* serve offered sign-in methods and password reset ([#802](https://github.com/structured-id/sid/pull/802))

## [0.2.47](https://github.com/structured-id/sid/compare/v0.2.46...v0.2.47) - 2026-11-25

### Added

- *(engine)* run the account client in the installation's process ([#797](https://github.com/structured-id/sid/pull/797))

## [0.2.46](https://github.com/structured-id/sid/compare/v0.2.45...v0.2.46) - 2026-11-25

### Added

- *(oauth)* choose the issuer's trusted authority for sign-in ([#795](https://github.com/structured-id/sid/pull/795))

## [0.2.45](https://github.com/structured-id/sid/compare/v0.2.44...v0.2.45) - 2026-11-24

### Added

- *(password)* replace a profile's sessions with its changed password ([#792](https://github.com/structured-id/sid/pull/792))

## [0.2.44](https://github.com/structured-id/sid/compare/v0.2.43...v0.2.44) - 2026-11-24

### Added

- *(oauth)* sign a request in where its user chose ([#789](https://github.com/structured-id/sid/pull/789))

### Other

- *(server)* drop the host entries no embedding host can use ([#786](https://github.com/structured-id/sid/pull/786))

## [0.2.43](https://github.com/structured-id/sid/compare/v0.2.42...v0.2.43) - 2026-11-24

### Added

- *(init)* open the installation over a store the host opened ([#783](https://github.com/structured-id/sid/pull/783))

## [0.2.42](https://github.com/structured-id/sid/compare/v0.2.41...v0.2.42) - 2026-11-24

### Fixed

- *(authn)* a connection asks for what its client uses ([#782](https://github.com/structured-id/sid/pull/782))

### Other

- *(serve)* assemble the installation apart from its listeners ([#778](https://github.com/structured-id/sid/pull/778))

## [0.2.41](https://github.com/structured-id/sid/compare/v0.2.40...v0.2.41) - 2026-11-24

### Other

- *(ui)* the account adapter calls its installation in process ([#775](https://github.com/structured-id/sid/pull/775))

## [0.2.40](https://github.com/structured-id/sid/compare/v0.2.39...v0.2.40) - 2026-11-24

### Fixed

- *(oidc)* confirm the consent page's context by its operation ([#768](https://github.com/structured-id/sid/pull/768))

## [0.2.39](https://github.com/structured-id/sid/compare/v0.2.38...v0.2.39) - 2026-11-24

### Added

- *(infra)* one flag selects a local publication's platform ([#765](https://github.com/structured-id/sid/pull/765))

## [0.2.38](https://github.com/structured-id/sid/compare/v0.2.37...v0.2.38) - 2026-11-24

### Added

- *(engine)* ce work without required mail or site ([#763](https://github.com/structured-id/sid/pull/763))

### Fixed

- *(oidc)* keep the sign-in page's hints on the consent page ([#758](https://github.com/structured-id/sid/pull/758))

### Other

- run tests and isolation checks in parallel groups ([#762](https://github.com/structured-id/sid/pull/762))

## [0.2.37](https://github.com/structured-id/sid/compare/v0.2.36...v0.2.37) - 2026-11-23

### Fixed

- *(embedded)* keep a lost master and serve browsers without a token signer ([#756](https://github.com/structured-id/sid/pull/756))

## [0.2.36](https://github.com/structured-id/sid/compare/v0.2.35...v0.2.36) - 2026-11-23

### Added

- *(authz)* withhold a group grant from its grantor ([#747](https://github.com/structured-id/sid/pull/747))

### Fixed

- *(identity)* carry primary contacts in ListProfiles ([#740](https://github.com/structured-id/sid/pull/740))

### Other

- *(storage)* serialize keyed commands only on their key ([#750](https://github.com/structured-id/sid/pull/750))
- migrate the shared test databases once per run ([#743](https://github.com/structured-id/sid/pull/743))

## [0.2.35](https://github.com/structured-id/sid/compare/v0.2.34...v0.2.35) - 2026-11-22

### Added

- *(server)* serve the account pages and console ([#735](https://github.com/structured-id/sid/pull/735))

## [0.2.34](https://github.com/structured-id/sid/compare/v0.2.33...v0.2.34) - 2026-11-21

### Other

- *(server)* drop settings a standalone installation derives or stores ([#730](https://github.com/structured-id/sid/pull/730))

## [0.2.33](https://github.com/structured-id/sid/compare/v0.2.32...v0.2.33) - 2026-11-21

### Added

- *(authn)* gate every authorization on recorded consent ([#726](https://github.com/structured-id/sid/pull/726))
- *(server)* serve the account client apart from the pages ([#717](https://github.com/structured-id/sid/pull/717))
- *(server)* account pages mount without a cabinet client ([#714](https://github.com/structured-id/sid/pull/714))

### Fixed

- *(authn)* select a receiver's issuer by its segment ([#722](https://github.com/structured-id/sid/pull/722))

## [0.2.32](https://github.com/structured-id/sid/compare/v0.2.31...v0.2.32) - 2026-11-19

### Added

- *(authn)* passwordless registration with a first passkey ([#706](https://github.com/structured-id/sid/pull/706))

### Fixed

- *(authn)* refuse the sign-in page's enrollment by its own reason ([#704](https://github.com/structured-id/sid/pull/704))
- *(oauth)* ask for the sign-in page at each request ([#702](https://github.com/structured-id/sid/pull/702))
- *(second-factor)* a refused TOTP finish keeps the enrollment ([#695](https://github.com/structured-id/sid/pull/695))

### Other

- *(transcoder)* a sign-in over annotated HTTP delivers its session cookie ([#698](https://github.com/structured-id/sid/pull/698))
- *(authn)* one browser session core, proxy off the decision service ([#697](https://github.com/structured-id/sid/pull/697))

## [0.2.31](https://github.com/structured-id/sid/compare/v0.2.30...v0.2.31) - 2026-11-18

### Added

- *(issuer)* root-address the installation base issuer ([#694](https://github.com/structured-id/sid/pull/694))

### Other

- *(deps)* replace chrono with jiff ([#687](https://github.com/structured-id/sid/pull/687))

## [0.2.30](https://github.com/structured-id/sid/compare/v0.2.29...v0.2.30) - 2026-11-17

### Added

- enforce each method's declared access rule ([#670](https://github.com/structured-id/sid/pull/670))
- *(fed)* carry the coordinating route's return address on its entry connection ([#662](https://github.com/structured-id/sid/pull/662))
- *(federation)* return an entry to a host page ([#654](https://github.com/structured-id/sid/pull/654))
- *(federation)* deliver the site's admission to the platform ([#650](https://github.com/structured-id/sid/pull/650))
- *(fed)* register another organization's site and read CA status apart ([#645](https://github.com/structured-id/sid/pull/645))
- *(federation)* receiving side of federated sign-in ([#643](https://github.com/structured-id/sid/pull/643))
- *(oauth)* keep a kept request's origin through redemption ([#641](https://github.com/structured-id/sid/pull/641))
- *(authn)* carry the Binding presentation in the ID token ([#639](https://github.com/structured-id/sid/pull/639))
- *(admin)* store and serve incoming Profile admission ([#629](https://github.com/structured-id/sid/pull/629))

### Fixed

- *(work)* end an abandoned last attempt with its alert ([#664](https://github.com/structured-id/sid/pull/664))

### Other

- *(audit)* keep audit chain digests as binary end to end ([#681](https://github.com/structured-id/sid/pull/681))
- *(ui-host)* qualify the browser adapter against a real issuer ([#679](https://github.com/structured-id/sid/pull/679))
- *(machine)* a lost rotation is replaced only by a new command ([#668](https://github.com/structured-id/sid/pull/668))
- *(oauth)* check a Profile's standing session; drop code redemption tracking ([#652](https://github.com/structured-id/sid/pull/652))
- durable delivery tails and sign-in codes through the server's work ([#647](https://github.com/structured-id/sid/pull/647))

## [0.2.29](https://github.com/structured-id/sid/compare/v0.2.28...v0.2.29) - 2026-11-13

### Fixed

- *(server)* mount no route for the platform CA publication ([#627](https://github.com/structured-id/sid/pull/627))
- *(ui-host)* end a session the API refused before its logout arrives ([#614](https://github.com/structured-id/sid/pull/614))

## [0.2.28](https://github.com/structured-id/sid/compare/v0.2.27...v0.2.28) - 2026-11-12

### Added

- *(authz)* replace a role assignment set at its revision ([#606](https://github.com/structured-id/sid/pull/606))
- *(authz)* make an envelope's maximum validity optional ([#604](https://github.com/structured-id/sid/pull/604))

### Other

- *(notify)* drop the trial onboarding mail from the defaults ([#579](https://github.com/structured-id/sid/pull/579))

## [0.2.27](https://github.com/structured-id/sid/compare/v0.2.26...v0.2.27) - 2026-11-10

### Added

- *(authn)* observe durable work in the runner ([#571](https://github.com/structured-id/sid/pull/571))

### Other

- *(storage)* keyed commits under one period no longer serialize ([#573](https://github.com/structured-id/sid/pull/573))
- *(work)* drop the backlog capacity from the work store ([#568](https://github.com/structured-id/sid/pull/568))

## [0.2.26](https://github.com/structured-id/sid/compare/v0.2.25...v0.2.26) - 2026-11-09

### Fixed

- *(authn)* compare only the newest depth passwords ([#564](https://github.com/structured-id/sid/pull/564))
- *(notify)* keyed template commands and bounded keyed results ([#558](https://github.com/structured-id/sid/pull/558))
- *(operation)* answer a retry of seven keyed methods ([#555](https://github.com/structured-id/sid/pull/555))
- *(authn)* store a sign-in code with the work mailing it ([#547](https://github.com/structured-id/sid/pull/547))
- *(serve)* password operations ready only with the ZKPP keys ([#543](https://github.com/structured-id/sid/pull/543))

### Other

- *(server)* keyed command retries across replicas and transports ([#562](https://github.com/structured-id/sid/pull/562))
- *(work)* commit a handler's next stage with its completion ([#551](https://github.com/structured-id/sid/pull/551))
- *(authn)* shared second-factor removal ([#540](https://github.com/structured-id/sid/pull/540))

## [0.2.25](https://github.com/structured-id/sid/compare/v0.2.24...v0.2.25) - 2026-11-08

### Other

- *(authn)* shared second-factor mechanism ([#537](https://github.com/structured-id/sid/pull/537))

## [0.2.24](https://github.com/structured-id/sid/compare/v0.2.23...v0.2.24) - 2026-11-08

### Added

- *(authn)* deliver a completed sign-in again after a lost response ([#533](https://github.com/structured-id/sid/pull/533))
- *(sid)* an embedding host runs passwords with proof, projects, machines and devices ([#531](https://github.com/structured-id/sid/pull/531))
- *(storage)* portable snapshot that moves every stored record ([#525](https://github.com/structured-id/sid/pull/525))
- *(sid)* enroll and rotate device keys through their ceremony ([#523](https://github.com/structured-id/sid/pull/523))

### Other

- *(sid)* assemble the CE work an installation owes ([#529](https://github.com/structured-id/sid/pull/529))
- package the engine closure for external hosts ([#527](https://github.com/structured-id/sid/pull/527))
- *(sid)* move sign-in completions into the engine ([#519](https://github.com/structured-id/sid/pull/519))
- *(engine)* issuer discovery, keys and UserInfo in the engine library ([#517](https://github.com/structured-id/sid/pull/517))
- *(engine)* end-session endpoint in the engine library ([#515](https://github.com/structured-id/sid/pull/515))
- *(engine)* authorization endpoint in the engine library ([#513](https://github.com/structured-id/sid/pull/513))
- *(engine)* device approval and session queries in the engine library ([#511](https://github.com/structured-id/sid/pull/511))
- *(engine)* mailbox sign-in in the engine library ([#509](https://github.com/structured-id/sid/pull/509))
- *(engine)* second factors in the engine library ([#507](https://github.com/structured-id/sid/pull/507))
- *(engine)* passkey ceremonies in the engine library ([#505](https://github.com/structured-id/sid/pull/505))
- *(engine)* password replacement in the engine library ([#503](https://github.com/structured-id/sid/pull/503))
- *(engine)* self-registration in the engine library ([#501](https://github.com/structured-id/sid/pull/501))
- *(engine)* password sign-in in the engine library ([#499](https://github.com/structured-id/sid/pull/499))
- *(engine)* sign-in rules and sessions in the engine library ([#497](https://github.com/structured-id/sid/pull/497))
- *(engine)* OAuth endpoints in the engine library ([#495](https://github.com/structured-id/sid/pull/495))
- *(engine)* profile administration in the engine library ([#493](https://github.com/structured-id/sid/pull/493))
- *(engine)* upstream provider administration in the engine library ([#491](https://github.com/structured-id/sid/pull/491))
- *(engine)* personal access tokens in the engine library ([#489](https://github.com/structured-id/sid/pull/489))
- *(engine)* sign-in flow configuration in the engine library ([#487](https://github.com/structured-id/sid/pull/487))
- *(engine)* branding in the engine library ([#485](https://github.com/structured-id/sid/pull/485))
- *(engine)* provisioning connectors in the engine library ([#483](https://github.com/structured-id/sid/pull/483))
- *(engine)* security policy in the engine library ([#481](https://github.com/structured-id/sid/pull/481))
- *(engine)* self-service account in the engine library ([#479](https://github.com/structured-id/sid/pull/479))
- *(engine)* email provider settings in the engine library ([#477](https://github.com/structured-id/sid/pull/477))
- *(engine)* enrollment in the engine library ([#475](https://github.com/structured-id/sid/pull/475))
- *(engine)* profile management and governance in the engine library ([#473](https://github.com/structured-id/sid/pull/473))
- *(engine)* authorization management in the engine library ([#471](https://github.com/structured-id/sid/pull/471))
- *(engine)* an embedded installation decides permissions in process ([#466](https://github.com/structured-id/sid/pull/466))
- *(infra)* shared inbound gRPC adapters, cores without the transport ([#468](https://github.com/structured-id/sid/pull/468))
- *(engine)* project management in the engine library ([#469](https://github.com/structured-id/sid/pull/469))
- *(engine)* machine identity operations in the engine library ([#460](https://github.com/structured-id/sid/pull/460))
- *(engine)* engine library without the gRPC transport ([#462](https://github.com/structured-id/sid/pull/462))
- *(authn)* authenticate a caller without the gRPC transport ([#457](https://github.com/structured-id/sid/pull/457))
- *(engine)* the engine library is the sid package ([#449](https://github.com/structured-id/sid/pull/449))

## [0.2.23](https://github.com/structured-id/sid/compare/v0.2.22...v0.2.23) - 2026-11-06

### Added

- *(admin)* typed ids in admin, federation and session validation ([#452](https://github.com/structured-id/sid/pull/452))
- *(storage)* store sqlite ids as 16-byte blobs ([#447](https://github.com/structured-id/sid/pull/447))

## [0.2.22](https://github.com/structured-id/sid/compare/v0.2.21...v0.2.22) - 2026-11-06

### Added

- *(storage)* CoordiNode backend for embedding server hosts ([#436](https://github.com/structured-id/sid/pull/436))

## [0.2.21](https://github.com/structured-id/sid/compare/v0.2.20...v0.2.21) - 2026-11-06

### Added

- *(engine)* open an installation from typed settings ([#446](https://github.com/structured-id/sid/pull/446))
- *(engine)* consumable lifecycle for work and maintenance ([#443](https://github.com/structured-id/sid/pull/443))

## [0.2.20](https://github.com/structured-id/sid/compare/v0.2.19...v0.2.20) - 2026-11-06

### Added

- *(authz)* typed identifiers in authorization ([#429](https://github.com/structured-id/sid/pull/429))

## [0.2.19](https://github.com/structured-id/sid/compare/v0.2.18...v0.2.19) - 2026-11-05

### Other

- *(proto)* build on fields numbered in place ([#422](https://github.com/structured-id/sid/pull/422))
- *(authz)* resolve roles in a fixed number of reads ([#424](https://github.com/structured-id/sid/pull/424))

## [0.2.18](https://github.com/structured-id/sid/compare/v0.2.17...v0.2.18) - 2026-11-05

### Added

- *(operation)* bind keyed-creation identifiers in the operation store ([#416](https://github.com/structured-id/sid/pull/416))

## [0.2.17](https://github.com/structured-id/sid/compare/v0.2.16...v0.2.17) - 2026-11-05

### Other

- update Cargo.toml dependencies

## [0.2.16](https://github.com/structured-id/sid/compare/v0.2.15...v0.2.16) - 2026-11-05

### Added

- *(identity)* typed identity and account references ([#411](https://github.com/structured-id/sid/pull/411))

## [0.2.15](https://github.com/structured-id/sid/compare/v0.2.14...v0.2.15) - 2026-11-05

### Added

- *(authn)* binary references on the sign-in path ([#409](https://github.com/structured-id/sid/pull/409))
- *(authn)* binary OPAQUE login id and raw TOTP secret ([#406](https://github.com/structured-id/sid/pull/406))

## [0.2.14](https://github.com/structured-id/sid/compare/v0.2.13...v0.2.14) - 2026-11-05

### Added

- *(authn)* renewable native sessions bound to the application key ([#397](https://github.com/structured-id/sid/pull/397))

### Fixed

- *(authn)* return a declined sign-in to the application ([#401](https://github.com/structured-id/sid/pull/401))
- *(ui-host)* end application sessions on back-channel logout ([#399](https://github.com/structured-id/sid/pull/399))

## [0.2.13](https://github.com/structured-id/sid/compare/v0.2.12...v0.2.13) - 2026-11-04

### Added

- *(server)* serve the issuer on a listener the caller holds ([#384](https://github.com/structured-id/sid/pull/384))

## [0.2.12](https://github.com/structured-id/sid/compare/v0.2.11...v0.2.12) - 2026-11-04

### Added

- *(operation)* keyed commands from proto retry rules under issued periods ([#380](https://github.com/structured-id/sid/pull/380))

## [0.2.11](https://github.com/structured-id/sid/compare/v0.2.10...v0.2.11) - 2026-11-03

### Other

- *(storage)* restore returns the backed-up state ([#353](https://github.com/structured-id/sid/pull/353))

## [0.2.10](https://github.com/structured-id/sid/compare/v0.2.9...v0.2.10) - 2026-11-03

### Fixed

- *(authn)* mail the password reset link ([#371](https://github.com/structured-id/sid/pull/371))
