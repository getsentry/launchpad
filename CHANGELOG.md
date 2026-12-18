# Changelog## 26.5.1

### Bug Fixes 🐛

- (android) Add missing Android binary chunk types and improve parsing robustness by @sentry in [#626](https://github.com/getsentry/launchpad/pull/626)

### Internal Changes 🔧

- (security) Add SafeDirectory to enforce path traversal checks by @runningcode in [#623](https://github.com/getsentry/launchpad/pull/623)

## 26.12.1

### Internal Changes 🔧

- (deps) Bump taskbroker-client to 0.20.40 by @untitaker with @sentry-junior in [#791](https://github.com/getsentry/launchpad/pull/791)

## 26.12.0

### New Features ✨

#### Deploy

- Deploy the plain image tag in every region by @oioki with @claude in [#786](https://github.com/getsentry/launchpad/pull/786)
- Run the distroless launchpad image in us by @oioki with @claude in [#783](https://github.com/getsentry/launchpad/pull/783)
- Run the distroless launchpad image in de by @oioki with @claude in [#779](https://github.com/getsentry/launchpad/pull/779)
- Run the distroless launchpad image in s4s2 by @oioki with @claude in [#777](https://github.com/getsentry/launchpad/pull/777)

#### Worker

- Serve push health checks on LAUNCHPAD_WORKER_HEALTH_PORT by @evanh in [#751](https://github.com/getsentry/launchpad/pull/751)
- Expose occupancy for Prometheus scraping by @enochtangg with @claude in [#735](https://github.com/getsentry/launchpad/pull/735)

### Bug Fixes 🐛

#### Android

- Support platform codenames in minSdkVersion manifest parsing by @sentry in [#788](https://github.com/getsentry/launchpad/pull/788)
- Validate bounds when parsing binary resources by @chromy in [#757](https://github.com/getsentry/launchpad/pull/757)

#### Other

- (ios) Preserve signed bundle symlinks when generating IPAs by @jamieQ in [#761](https://github.com/getsentry/launchpad/pull/761)
- (taskbroker) Bump taskbroker-client to 0.20.38 by @evanh in [#755](https://github.com/getsentry/launchpad/pull/755)

### Internal Changes 🔧

#### Deps

- Bump pydantic to 2.14.4 by @oioki in [#782](https://github.com/getsentry/launchpad/pull/782)
- Remove unused safety, pip-audit and bandit dev deps by @oioki in [#773](https://github.com/getsentry/launchpad/pull/773)
- Bump echarts and echarts-for-react in /web by @dependabot in [#766](https://github.com/getsentry/launchpad/pull/766)
- Bump joserfc from 1.7.0 to 1.7.6 by @dependabot in [#746](https://github.com/getsentry/launchpad/pull/746)
- Bump authlib from 1.7.2 to 1.9.1 by @dependabot in [#739](https://github.com/getsentry/launchpad/pull/739)
- Bump minimatch and typescript-eslint in /web by @dependabot in [#765](https://github.com/getsentry/launchpad/pull/765)
- Bump opentelemetry-api from 1.45.1 to 1.45.2 in /tests/e2e/mock-sentry-api by @dependabot in [#745](https://github.com/getsentry/launchpad/pull/745)
- Bump postcss from 8.5.5 to 8.5.33 in /web by @dependabot in [#742](https://github.com/getsentry/launchpad/pull/742)
- Bump source-map-js from 1.2.1 to 1.2.2 in /web by @dependabot in [#740](https://github.com/getsentry/launchpad/pull/740)
- Bump rollup from 4.43.0 to 4.68.7 in /web by @dependabot in [#738](https://github.com/getsentry/launchpad/pull/738)
- Bump virtualenv from 21.14.9 to 21.14.13 by @dependabot in [#747](https://github.com/getsentry/launchpad/pull/747)
- Bump anyio from 4.13.0 to 4.14.2 by @dependabot in [#693](https://github.com/getsentry/launchpad/pull/693)
- Bump taskbroker-client to 0.20.36 by @evanh with @claude in [#736](https://github.com/getsentry/launchpad/pull/736)
- Bump pillow from 12.3.0 to 13.0.0 by @dependabot in [#707](https://github.com/getsentry/launchpad/pull/707)
- Bump pyjwt from 2.13.0 to 2.15.0 by @dependabot in [#708](https://github.com/getsentry/launchpad/pull/708)

#### Deps Dev

- Bump cross-spawn from 7.0.6 to 7.1.2 in /web by @dependabot in [#780](https://github.com/getsentry/launchpad/pull/780)
- Bump @babel/core from 7.27.4 to 7.29.16 in /web by @dependabot in [#764](https://github.com/getsentry/launchpad/pull/764)
- Bump @humanfs/node from 0.16.6 to 0.16.8 in /web by @dependabot in [#763](https://github.com/getsentry/launchpad/pull/763)
- Bump minimatch from 9.0.5 to 9.0.9 in /web by @dependabot in [#748](https://github.com/getsentry/launchpad/pull/748)
- Bump vite from 6.4.2 to 6.4.6 in /web by @dependabot in [#744](https://github.com/getsentry/launchpad/pull/744)
- Bump browserslist from 4.25.0 to 4.29.6 in /web by @dependabot in [#743](https://github.com/getsentry/launchpad/pull/743)
- Bump brace-expansion from 2.0.2 to 2.1.8 in /web by @dependabot in [#741](https://github.com/getsentry/launchpad/pull/741)
- Bump flatted from 3.3.3 to 3.4.4 in /web by @dependabot in [#737](https://github.com/getsentry/launchpad/pull/737)

#### Gocd

- Fan out launchpad deploys from s4s2 to de and us in parallel by @NicoHinderling with @sentry-junior in [#769](https://github.com/getsentry/launchpad/pull/769)
- Deploy every region through ArgoCD only by @tnt-sentry in [#753](https://github.com/getsentry/launchpad/pull/753)
- Remove the deploy-canary stage by @tnt-sentry in [#754](https://github.com/getsentry/launchpad/pull/754)
- Deploy s4s2 through ArgoCD only by @tnt-sentry in [#752](https://github.com/getsentry/launchpad/pull/752)

#### Size

- Detect file types from magic bytes instead of file(1) by @oioki with @claude in [#768](https://github.com/getsentry/launchpad/pull/768)
- Compute zip metadata size without building a zip by @NicoHinderling and @oioki with @claude in [#697](https://github.com/getsentry/launchpad/pull/697)

#### Other

- (android) Invoke the bundletool and apksigner jars directly by @oioki with @claude in [#771](https://github.com/getsentry/launchpad/pull/771)
- (cloudbuild) Publish the distroless image under the plain tags by @oioki with @claude in [#785](https://github.com/getsentry/launchpad/pull/785)
- (docker) Move to Debian 13 and JRE 21 by @oioki in [#750](https://github.com/getsentry/launchpad/pull/750)
- (objectstore) Upload app icons without compression by @jan-auer with @sentry-junior in [#749](https://github.com/getsentry/launchpad/pull/749)
- (release) Update .craft.yml for craft 3.9.0 by @BYK with @sentry-junior in [#729](https://github.com/getsentry/launchpad/pull/729)
- Drop the debian image variant by @oioki with @claude in [#787](https://github.com/getsentry/launchpad/pull/787)
- Bump action-enforce-license-compliance for Sentry CLI v4 by @BYK with @sentry-junior in [#781](https://github.com/getsentry/launchpad/pull/781)
- Run the test suite in the distroless image by @oioki with @claude in [#778](https://github.com/getsentry/launchpad/pull/778)
- Publish a distroless image variant to ghcr.io by @oioki with @claude in [#776](https://github.com/getsentry/launchpad/pull/776)
- Add a distroless image variant behind --target distroless by @oioki with @claude in [#775](https://github.com/getsentry/launchpad/pull/775)
- Stop installing zip, unzip and file by @oioki with @claude in [#774](https://github.com/getsentry/launchpad/pull/774)
- Probe container health without a shell by @oioki with @claude in [#767](https://github.com/getsentry/launchpad/pull/767)

## 26.11.0

### New Features ✨

- (worker) Add opt-in wait for child exit during recycling by @jamieQ in [#734](https://github.com/getsentry/launchpad/pull/734)

### Internal Changes 🔧

#### Deps

- Bump sentry-sdk to 2.74.0 by @mjq with @sentry-junior in [#730](https://github.com/getsentry/launchpad/pull/730)
- Bump taskbroker-client to 0.20.32 by @untitaker with @sentry-junior in [#727](https://github.com/getsentry/launchpad/pull/727)

#### Other

- (apple) Reduce native parser lifetimes by @jamieQ in [#733](https://github.com/getsentry/launchpad/pull/733)
- (release) Bump getsentry/craft to v3 by @BYK with @sentry-junior in [#728](https://github.com/getsentry/launchpad/pull/728)
- Bump Python to 3.14.10 and uv to 0.13.7 by @oioki in [#731](https://github.com/getsentry/launchpad/pull/731)

## 26.10.1

### New Features ✨

- (tracing) Migrate to span streaming by @sentrivana in [#705](https://github.com/getsentry/launchpad/pull/705)

### Bug Fixes 🐛

- (android) Ignore non-element manifest children by @jamieQ in [#701](https://github.com/getsentry/launchpad/pull/701)
- (docker) Bump python base image to 3.14.10-slim-bookworm by @sentry-junior in [#721](https://github.com/getsentry/launchpad/pull/721)

### Internal Changes 🔧

#### Deps

- Bump pip from 26.1.2 to 26.2 by @dependabot in [#714](https://github.com/getsentry/launchpad/pull/714)
- Bump cryptography from 48.0.0 to 50.0.0 by @dependabot in [#713](https://github.com/getsentry/launchpad/pull/713)
- Bump anyio from 4.13.0 to 4.14.2 in /tests/e2e/mock-sentry-api by @dependabot in [#711](https://github.com/getsentry/launchpad/pull/711)
- Bump uv to 0.13.5 by @sentry-junior in [#722](https://github.com/getsentry/launchpad/pull/722)
- Bump grpcio to 1.84.1 by @sentry-junior in [#723](https://github.com/getsentry/launchpad/pull/723)
- Upgrade objectstore-client to 0.3.0 by @sentry-junior in [#720](https://github.com/getsentry/launchpad/pull/720)
- Bump urllib3 from 2.7.0 to 2.8.0 by @dependabot in [#712](https://github.com/getsentry/launchpad/pull/712)
- Bump h2 from 4.3.0 to 4.4.1 by @dependabot in [#715](https://github.com/getsentry/launchpad/pull/715)
- Bump multidict from 6.7.1 to 6.9.1 by @dependabot in [#716](https://github.com/getsentry/launchpad/pull/716)
- Bump virtualenv from 21.4.2 to 21.14.9 by @dependabot in [#717](https://github.com/getsentry/launchpad/pull/717)
- Bump aiohttp from 3.14.0 to 3.14.4 by @dependabot in [#718](https://github.com/getsentry/launchpad/pull/718)
- Bump nltk from 3.9.4 to 3.10.4 by @dependabot in [#706](https://github.com/getsentry/launchpad/pull/706)
- Bump starlette from 0.38.6 to 1.3.1 in /tests/e2e/mock-sentry-api by @dependabot in [#710](https://github.com/getsentry/launchpad/pull/710)
- Bump python-multipart from 0.0.20 to 0.0.31 in /tests/e2e/mock-sentry-api by @dependabot in [#694](https://github.com/getsentry/launchpad/pull/694)
- Bump certifi to 2026.10.19 by @sentry-junior in [#704](https://github.com/getsentry/launchpad/pull/704)
- Bump sentry-arroyo to 2.47.0 by @sentry-junior in [#703](https://github.com/getsentry/launchpad/pull/703)

#### Other

- Pin Python jobs to ubuntu-24.04 by @sentry-junior in [#709](https://github.com/getsentry/launchpad/pull/709)

## 26.10.0

### Bug Fixes 🐛

- (worker) Bump taskbroker-client to 0.20.26 by @evanh in [#695](https://github.com/getsentry/launchpad/pull/695)

### Internal Changes 🔧

#### Gocd

- Make App credentials available to image deploy jobs by @joshuarli in [#699](https://github.com/getsentry/launchpad/pull/699)
- Bump gocd-jsonnet to v3.0.10, dropping the us2 pipeline by @chazdnato in [#698](https://github.com/getsentry/launchpad/pull/698)

#### Size

- Remove JSON summary option schema by @jamieQ in [#687](https://github.com/getsentry/launchpad/pull/687)
- Always use compact Swift demangler output by @jamieQ in [#686](https://github.com/getsentry/launchpad/pull/686)

#### Other

- Pull base images from getsentry/image-mirror by @sentry-junior in [#700](https://github.com/getsentry/launchpad/pull/700)
- Bump js-yaml to 4.3.2 by @jamieQ in [#696](https://github.com/getsentry/launchpad/pull/696)
- Update sentry-options to 1.2.10 by @jamieQ in [#690](https://github.com/getsentry/launchpad/pull/690)
- Pass only required secret to sentry-options validation by @NicoHinderling in [#685](https://github.com/getsentry/launchpad/pull/685)

### Other

- SEC-1901: use readonly bot for schema validation by @Jeffreyhung in [#689](https://github.com/getsentry/launchpad/pull/689)

## 26.9.0

### New Features ✨

#### Size

- Store app icons in preprod_size by @NicoHinderling in [#684](https://github.com/getsentry/launchpad/pull/684)
- Add Apple binary analysis telemetry by @jamieQ in [#682](https://github.com/getsentry/launchpad/pull/682)
- Log the binary analysis pool size at INFO by @NicoHinderling in [#673](https://github.com/getsentry/launchpad/pull/673)
- Drive binary analysis worker count from sentry-options by @NicoHinderling in [#672](https://github.com/getsentry/launchpad/pull/672)
- Log per-insight timing in Apple analyzer by @NicoHinderling in [#665](https://github.com/getsentry/launchpad/pull/665)

#### Worker

- Tag processing duration with platform (ios/android/timeout/failed) by @NicoHinderling in [#667](https://github.com/getsentry/launchpad/pull/667)
- Tag processing duration metric with organization_slug by @NicoHinderling in [#666](https://github.com/getsentry/launchpad/pull/666)

#### Other

- (logging) Stamp the artifact id onto every log record by @NicoHinderling in [#670](https://github.com/getsentry/launchpad/pull/670)
- (options) Wire up sentry-options for dynamic config by @NicoHinderling in [#668](https://github.com/getsentry/launchpad/pull/668)

### Bug Fixes 🐛

- (size) Keep demangle parallelism inside binary analysis workers by @NicoHinderling in [#671](https://github.com/getsentry/launchpad/pull/671)

### Internal Changes 🔧

#### Size

- Reduce overlapping LIEF object lifetimes by @jamieQ in [#680](https://github.com/getsentry/launchpad/pull/680)
- Reduce Apple symbol analysis memory by @jamieQ in [#679](https://github.com/getsentry/launchpad/pull/679)
- Add compact Swift demangling rollout by @jamieQ in [#677](https://github.com/getsentry/launchpad/pull/677)
- Remove per-binary full GC by @jamieQ in [#676](https://github.com/getsentry/launchpad/pull/676)
- Parallelize Apple binary analysis across processes by @NicoHinderling in [#663](https://github.com/getsentry/launchpad/pull/663)
- Dedupe images in ImageOptimization insight by @NicoHinderling in [#664](https://github.com/getsentry/launchpad/pull/664)

#### Other

- (android) Target bundletool builds to device by @jamieQ in [#658](https://github.com/getsentry/launchpad/pull/658)
- (claude) Disable co-author attribution by @sentry-junior in [#647](https://github.com/getsentry/launchpad/pull/647)
- (options) Validate sentry-options schema changes on PRs by @NicoHinderling in [#669](https://github.com/getsentry/launchpad/pull/669)
- Remove unused MinIO E2E scaffolding by @jamieQ in [#681](https://github.com/getsentry/launchpad/pull/681)

## 26.8.0

### Bug Fixes 🐛

- (deps) Bump Pillow to 12.3.0 by @jamieQ in [#650](https://github.com/getsentry/launchpad/pull/650)
- (preprod) Accept CFBundleVersion groups beyond the third by @trevor-e in [#657](https://github.com/getsentry/launchpad/pull/657)
- Clean up bundletool temporary files by @jamieQ in [#655](https://github.com/getsentry/launchpad/pull/655)

### Internal Changes 🔧

- (android) Cache DEX lookup tables by @jamieQ in [#656](https://github.com/getsentry/launchpad/pull/656)
- Record and collect some DEX processing stats by @jamieQ in [#654](https://github.com/getsentry/launchpad/pull/654)
- Fix Android AAB cleanup and mapping cache by @jamieQ in [#653](https://github.com/getsentry/launchpad/pull/653)
- Add more spans to investigate long processing times by @jamieQ in [#652](https://github.com/getsentry/launchpad/pull/652)
- Replace curl-pipe-bash with action-setup-cli for Sentry CLI setup by @oioki in [#651](https://github.com/getsentry/launchpad/pull/651)

## 26.7.2

### Internal Changes 🔧

- (gocd) Bump gocd-jsonnet to 3.0.7 by @dmajere in [#648](https://github.com/getsentry/launchpad/pull/648)

## 26.7.0

### Bug Fixes 🐛

#### Taskworker

- Cleanup unused arg by @evanh in [#644](https://github.com/getsentry/launchpad/pull/644)
- Remove erroneous arg by @evanh in [#643](https://github.com/getsentry/launchpad/pull/643)

#### Other

- (preprod) Parse dotted Apple build numbers instead of dropping them by @trevor-e in [#645](https://github.com/getsentry/launchpad/pull/645)
- Support push-based workers in launchpad by @evanh in [#639](https://github.com/getsentry/launchpad/pull/639)

### Internal Changes 🔧

- (deps) Bump taskbroker-client to 0.20.0 by @untitaker in [#634](https://github.com/getsentry/launchpad/pull/634)
- (gocd) Deploy image from multi-region registry by @chromy in [#646](https://github.com/getsentry/launchpad/pull/646)
- Remove unused HEALTHCHECK_MAX_AGE_SECONDS constant by @NicoHinderling in [#638](https://github.com/getsentry/launchpad/pull/638)

### Other

- chore(tasks) Remove metrics prefix from taskworker runtime by @markstory in [#637](https://github.com/getsentry/launchpad/pull/637)
- chore(tasks) Switch to taskbroker-client metrics by @markstory in [#635](https://github.com/getsentry/launchpad/pull/635)

## 26.6.0

### Bug Fixes 🐛

- (size) Skip empty image files and demote UnidentifiedImageError logging by @sentry in [#629](https://github.com/getsentry/launchpad/pull/629)

### Internal Changes 🔧

- Brew-managed uv, requirements -> uv.lock, pin 3.14.4-slim-bookworm by @kenzoengineer in [#631](https://github.com/getsentry/launchpad/pull/631)

## 26.5.2

### Internal Changes 🔧

- (gocd) Gocd-jsonnet 3.0.4 by @dmajere in [#628](https://github.com/getsentry/launchpad/pull/628)

