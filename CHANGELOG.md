# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.3.0] - 2026-12-26

### Added

- **Translations**: the mail, Slack and incomplete-check notifications and the Pulse card go through `security-alerts::alerts`; `php artisan vendor:publish --tag=security-alerts-lang` to translate them. Dates in mail use the locale's month names. English is unchanged.

### Security

- The HTTP MCP endpoint (`mcp.path`) now checks the `view-security-alerts` gate after `mcp.middleware`, when the app defines it, like the Filament plugin does: a signed-in user the gate doesn't allow gets a 403. Apps without the gate see no change.

### Changed

- CI runs on PHP 8.5, every week, and on MySQL 8.4, MariaDB 11 and PostgreSQL 17 beside SQLite.

## [2.2.0] - 2026-12-24

### Added

- A failing check no longer looks like all clear. `SecurityAlerts::lastCheck()` also gives `problems`, `notes`, `unchecked`, `last_complete_at`, `incomplete_since` and `incomplete_runs`. The health check warns when the last check was incomplete and fails once none has been complete for `incomplete.fail_after_days` (3; `->failAfterDaysIncomplete()`). The weekly digest says when the last complete check was and what failed since, with the count line and notes. After `incomplete.notify_after` (3) incomplete scheduled checks in a row, one `CheckIncomplete` notification goes out, and again only after a complete check.

- `security-alerts:check` lists packages not checked and notes under the table (they were only in `--json`), with "…and N more" past ten.
- KEV findings past CISA's due date say "overdue since <date>" in the command, the mail and Slack, instead of "patch by".
- The alert mail and Slack message end with a count line when the check couldn't vouch for everything ("2 packages couldn't be checked and 1 note"), and the mail lists the notes.
- Malicious packages (OSV `MAL-` records) show as **Malicious**, "remove it", ranked with exploited ones, and are counted in the summary.

- Ignoring an advisory, with a reason and an expiry: composer.json's `config.audit.ignore` (a list of ids, or ids with reasons) and a new `ignore` config list of `['id' => ..., 'reason' => ..., 'until' => 'YYYY-MM-DD']`. Ignored findings are listed by the command and in `--json`, not hidden; once `until` has passed they alert again.

- `npm-shrinkwrap.json` (preferred when both are there, as npm does) and `bun.lock` are read when `npm.lockfile` is null. A `yarn.lock`, `pnpm-lock.yaml` or `bun.lockb` without one of them adds a note saying npm packages weren't checked, instead of a clean-looking report.

### Changed

- Requires `ruvelo/security-advisories` ^1.3.
- `composer.include_dev` takes `null`: Composer's dev packages are checked when they are installed (`vendor/composer/installed.json` says so), since many servers run `composer install` without `--no-dev`, and a dev tool there can be exploited (Ignition's CVE-2021-3129 is in CISA's catalogue). Recommended; the default stays `false`, so nothing changes until you set it.
- Composer versions come from `vendor/composer/installed.json` when it is there: a package whose installed version differs from `composer.lock` is checked at the installed version, with a note.
- HTTP goes through Laravel's `Http` facade by default (`Ruvelo\SecurityAlerts\Http\HttpFacadeClient`, a PSR-18 client), so `Http::fake()` and `Http::preventStrayRequests()` work in your app's tests, and the app's global HTTP options, a proxy for one, apply. A client bound to `Psr\Http\Client\ClientInterface` is still used instead.
- The daily check runs at a minute between 07:00 and 07:59 picked from a hash of the app's key (or name and URL), the same every day, instead of every app at 07:00 exactly. `schedule.time` now defaults to null; an hour alone (`05`) spreads within that hour, and `HH:MM` is used exactly, so a published config that still says `07:00` keeps 07:00 (set it to null to spread). Its overlap lock expires after an hour (`withoutOverlapping(60)`) rather than 24, so a run that died doesn't make the next day's check skip.

### Fixed

- Docs: the exception classes (only `NotInstalled` extends `SecurityAlertsException`; the core's extend `SecurityAdvisoriesException`), what the Valtry and public paths have in common (they normally agree, not always at the same moment), and the README's screenshots are captioned as the demo.
- An alert is no longer resolved when its package is now listed as not checked (installed from git or a path, an unreadable version) or named in a note. An ecosystem that wasn't checked still resolves nothing.
- Notifications are sent per recipient and channel, each on its own: a broken Slack webhook no longer stops the mail, or makes it repeat every day. Only the failed delivery is tried again with the next check (what it still owes is kept in the cache). A failed send is reported, not thrown, so the check still records its result.
- `security-alerts:check` exits with `3`, not `1`, when it couldn't run (an unknown `--fail-on`, the migration not run for `--notify`, an internal error), so CI no longer reads an error as "vulnerable". With `--json` an error prints `{"error": "..."}`. `0`, `1` and `2` keep their meaning.
- `RUVELO_ADVISORIES_SOURCE=public` in `.env` now survives `php artisan config:cache`: the config file reads it. Before, a cached config never saw it and Valtry was asked. A published config needs the new `source` line.

## [2.1.0] - 2026-12-17

### Changed

- Guzzle 8 is allowed next to Guzzle 7 (`guzzlehttp/guzzle` `^7.8.2|^8.6.5`), so Laravel 13 apps can move to it.

## [2.0.0] - 2026-10-13

The package now runs on [`ruvelo/security-advisories`](https://github.com/Ruvelo/security-advisories) ^1.1, the core shared by Ruvelo's security packages, instead of its own copy of the lockfile reading, sources, matching and reconciling. A change to how results are built now needs a core release or a Valtry deploy, not a release of this package.

**Upgrading:** for most apps, nothing to do: stored alerts are recognised, so nothing is sent again. By default a check now asks Valtry's Advisory API (package names only, never versions; signed answers) and falls back to the public feeds automatically. To never contact Valtry, set `SECURITY_ALERTS_SOURCE=public`. It is a major release because code that uses the package's classes directly may need small changes, listed under **Breaking**.

### Added

- Valtry's signed Advisory API as the default source, with automatic fallback to Packagist, OSV and CISA KEV. Config `source` (`SECURITY_ALERTS_SOURCE`, `valtry` or `public`) and `valtry_url`; `RUVELO_ADVISORIES_SOURCE=public` in the environment also opts out.
- The data source in the output: the command summary ("Checked 67 Composer and 38 npm packages via Valtry, signed" or "via public feeds"), `source` and `sources` in `--json`, and the demo's report.
- `SecurityAlerts::sourceLabel()` and `SecurityAlerts::toArray()`.
- Bind a PSR-18 client to `Psr\Http\Client\ClientInterface` to use your own for HTTP.

### Breaking

- `Finding::$version` is now `installed`, `$dev` is `isDev` and `Severity::Unknown` is `NotRated`. `KevEntry` dates are `DateTimeImmutable`. The classes moved to the core; the old `Ruvelo\SecurityAlerts\...` class names still resolve, but the renamed members do not.
- The core's exceptions (`Ruvelo\SecurityAdvisories\Exceptions\*`) do not extend `SecurityAlertsException`. Catch `Ruvelo\SecurityAdvisories\Exceptions\SecurityAdvisoriesException` as well, or `Throwable`.

### Changed

- Finding identity is stable across sources: a stored alert is matched by its key, its CVE and its aliases, so the same vulnerability reported under another id is neither new nor resolved. Alerts stored by 1.0 are recognised the same way.
- HTTP goes through Guzzle (PSR-18), the cache through PSR-16. `http.timeout` and `http.tries` still apply to the public feeds; Valtry gets 5 seconds.
- `--json` keeps `version` beside `installed`, and the table still stores unrated severities as `unknown`.
- Wording of some `problems` and of the invalid `--fail-on` message comes from the core. An incomplete check (any problem) now resolves nothing, where 1.0 still resolved ecosystems that had been checked in full.
- `sources.kev.enabled = false` only skips downloading CISA's catalogue; Valtry's answers carry the exploited verdict.

### Removed

- The package's own lockfile readers, Packagist, OSV and KEV clients, version matching and report classes (now in the core).

## [1.0.0] - 2026-10-12

First release.

### Added

- `SecurityAlerts::scan()`: reads `composer.lock` and `package-lock.json` (lockfile versions 1 to 3), asks Packagist's security advisories API (Composer) and OSV.dev (npm), and returns a `Report` of `Finding`s, exploited first, then by severity. Missing or broken lockfiles and unreachable feeds become `$report->problems` instead of errors.
- CISA Known Exploited Vulnerabilities: findings whose CVE is in the catalogue are marked exploited, with the date added, the due date and known ransomware use.
- Fixed versions worked out from advisory ranges with `composer/semver`, including ranges split by minor version and "last affected" bounds (`>2.10.1`), and from OSV's ranges for npm.
- `SecurityAlerts::check()`: remembers findings in a `security_alerts` table, fires `VulnerabilityFound`, `VulnerabilityExploited` and `VulnerabilityResolved`, and sends one `VulnerabilitiesFound` notification for everything new or newly exploited. Each finding is sent once; unsent alerts wait for the next check; incomplete checks never resolve anything.
- Mail (`SECURITY_ALERTS_MAIL`), Slack webhooks (`SECURITY_ALERTS_SLACK_WEBHOOK`, with `laravel/slack-notification-channel`) and the app's own notifiables through `SecurityAlerts::notifyUsing()`. `notify.min_severity`; exploited findings are always sent.
- A daily scheduled check (07:00 by default, configurable or off) and an optional `WeeklyDigest` (`security-alerts:digest`).
- `php artisan security-alerts:check` with `--fail-on=exploited|critical|high|medium|any`, `--json`, `--notify` and `--fresh`; exit code 2 when the check was incomplete.
- Cached feeds, with a configurable store and lifetimes; configurable feed URLs for mirrors.
- `SecurityAlerts::open()` and `SecurityAlerts::lastCheck()`, which read the database only.
- Optional integrations: a Laravel Pulse card, a spatie/laravel-health check, and a read-only `list_security_alerts` MCP tool with laravel/mcp.
- `SecurityAlert` model factory with `exploited()`, `severity()`, `forPackage()`, `resolved()` and `pending()` states.
- Exceptions extending `SecurityAlertsException`: `NotInstalled`, `LockfileUnreadable`, `SourceUnavailable`, `InvalidThreshold`.
- Laravel Boost guidelines (`resources/boost/guidelines/core.blade.php`).

[Unreleased]: https://github.com/Ruvelo/laravel-security-alerts/compare/v2.3.0...HEAD
[2.3.0]: https://github.com/Ruvelo/laravel-security-alerts/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/Ruvelo/laravel-security-alerts/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/Ruvelo/laravel-security-alerts/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/Ruvelo/laravel-security-alerts/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/Ruvelo/laravel-security-alerts/releases/tag/v1.0.0
