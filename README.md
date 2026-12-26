<p align="center">
  <a href="https://ruvelo.github.io/laravel-security-alerts/"><img src="art/banner.png" alt="Laravel Security Alerts: know when a dependency turns dangerous" width="100%"></a>
</p>

<p align="center">
  <a href="https://ruvelo.github.io/laravel-security-alerts/"><strong>Live demo</strong></a> &nbsp;&nbsp;&nbsp;
  <a href="#configuration"><strong>Configuration</strong></a> &nbsp;&nbsp;&nbsp;
  <a href="#for-developers"><strong>Developer guide</strong></a> &nbsp;&nbsp;&nbsp;
  <a href="CHANGELOG.md"><strong>Changelog</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Ruvelo/laravel-security-alerts/actions/workflows/tests.yml"><img src="https://github.com/Ruvelo/laravel-security-alerts/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <img src="https://img.shields.io/badge/Laravel-12%20%7C%2013-3d4eff" alt="Laravel 12 | 13">
  <img src="https://img.shields.io/badge/PHP-8.3%2B-3d4eff" alt="PHP 8.3+">
  <img src="https://img.shields.io/badge/PHPStan-level%208-3d4eff" alt="PHPStan level 8">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3d4eff" alt="MIT license"></a>
</p>

# Laravel Security Alerts

**Know when a dependency turns dangerous.** `composer audit` only runs when someone types it. This package checks the exact Composer and npm versions your app runs every day, tells you once when one becomes vulnerable, and again when attackers start exploiting it in the wild.

Built to [the Ruvelo Five](https://ruvelo.github.io/#five): compact, correct, clear, complete, customisable.

```
composer require ruvelo/laravel-security-alerts
php artisan migrate
echo "SECURITY_ALERTS_MAIL=you@example.com" >> .env
```

That's all: the daily check schedules itself. Try `php artisan security-alerts:check` now, or see what it found in a made-up app in the [live demo](https://ruvelo.github.io/laravel-security-alerts/).

## A quick tour

<img src="art/screenshot-report.png" alt="The live demo: a report of 13 vulnerabilities in a Laravel app's packages, with an exploited Livewire flaw at the top, then critical, high, medium and low findings, each with the installed and fixed versions">

*The [live demo](https://ruvelo.github.io/laravel-security-alerts/): Halyard, a made-up app, with recorded advisories. The package itself shows this in the terminal and the mail.*

**Exploited now, patch today.** Advisories are matched against CISA's catalogue of [known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). A flaw that attackers are using goes to the top, whatever its score, with the day CISA listed it and the version that fixes it.

<img src="art/screenshot-terminal.png" alt="The output of php artisan security-alerts:check: a table with the exploited finding first and a one-line summary">

**In your terminal and in CI.** `php artisan security-alerts:check` prints the same report. `--fail-on=exploited` fails a pipeline, `--json` feeds anything else.

<table>
  <tr>
    <td width="50%"><img src="art/screenshot-mail.png" alt="The alert email: the exploited Livewire flaw in a panel, then the other new advisories"></td>
    <td width="50%"><img src="art/screenshot-mobile.png" alt="The live demo at phone width"></td>
  </tr>
  <tr>
    <td>One email for everything new, <strong>exploited first</strong>, through your own mailer. Never the same alert twice.</td>
    <td>The <strong>live demo</strong> page, at phone width: built from the package's report for a made-up app, with real recorded advisories. It is not a page the package adds to your app.</td>
  </tr>
</table>

## Features

- **Composer and npm**: exact versions from `composer.lock` and, if you have one, `npm-shrinkwrap.json`, `package-lock.json` (lockfile versions 1 to 3) or `bun.lock`. Missing files are fine. A `yarn.lock`, `pnpm-lock.yaml` or `bun.lockb` isn't read: the report says so in a note rather than looking clean. Packages installed from git, a file or a link aren't registry releases, so they're listed as not checked.
- **What actually runs**: with `vendor/composer/installed.json` present, installed versions win over the lockfile (a difference is shown as a note), and Composer's dev packages are checked when they are installed. On a server deployed without `--no-dev`, Ignition or a debug bar is a real risk.
- **Exploited in the wild first**: CVEs in CISA's KEV catalogue are marked, with the date added and the due date, and ranked above everything else.
- **What to update to**: the fixed version is worked out from the advisory's ranges with `composer/semver`, including ranges split by minor version. When an advisory only names the last affected release, it says so (`>2.10.1`).
- **Quiet**: each finding is sent once, and once more if it becomes exploited. Fixed ones are closed when the package is updated. A failed feed never closes anything, and a `cache:clear` never re-sends.
- **Mail, Slack and your own notifiables**, plus events (`VulnerabilityFound`, `VulnerabilityExploited`, `VulnerabilityResolved`) to hook anything else.
- **Scheduled for you**: a daily check between 07:00 and 07:59 (a minute fixed per app, so apps don't all ask at once), an optional weekly digest.
- **CI-ready command**: `--fail-on=exploited|critical|high|medium|any`, `--json`, exit code 2 when it couldn't check everything, 3 when it couldn't run.
- **No keys**: signed answers from Valtry's Advisory API (package names only, never versions), or Packagist, OSV.dev and CISA directly, which is also the automatic fallback and the opt-out (`SECURITY_ALERTS_SOURCE=public`).
- **Optional extras**: a [Laravel Pulse](https://pulse.laravel.com) card, a [spatie/laravel-health](https://github.com/spatie/laravel-health) check, an MCP tool for AI agents and [Laravel Boost](https://laravel.com/docs/boost) guidelines. None is required.

Watching many sites? [Valtry](https://valtry.co.uk/?utm_source=ruvelo&utm_medium=github&utm_campaign=laravel-security-alerts) scans them from the outside.

## Requirements

- PHP 8.3+
- Laravel 12 or 13, with the [scheduler](https://laravel.com/docs/scheduling#running-the-scheduler) running
- For Slack: `composer require laravel/slack-notification-channel` (3.6 or later)

## Where it looks, and what it sends

By default a check asks [Valtry's Advisory API](https://valtry.co.uk/docs/api/advisories), and uses the public feeds whenever Valtry can't answer. Both read the same advisory databases and are matched by the same code, so they normally agree; they can differ for a while when one has picked up a new or changed advisory before the other, and Valtry's answers carry the exploited verdict even with `sources.kev.enabled` off. The scanning, matching and comparing are done by [`ruvelo/security-advisories`](https://github.com/Ruvelo/security-advisories), the core shared by Ruvelo's security packages.

| Source | For | What leaves your server |
|---|---|---|
| Valtry Advisory API (default) | Composer and npm packages, and which advisories CISA lists as exploited | **Package names only**, and a random nonce. Never versions: they are matched on your server |
| [Packagist security advisories](https://packagist.org/apidoc#list-security-advisories) (fallback, or `public`) | Composer packages. It's the API `composer audit` uses, fed by the GitHub Advisory Database and FriendsOfPHP | Package names, in a POST of up to 200 at a time |
| [OSV.dev](https://osv.dev) (fallback, or `public`) | npm packages from the JavaScript lockfile | Package names and versions; then each matching advisory is fetched by its ID |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (fallback, or `public`) | Which CVEs are being exploited | Nothing: the catalogue is downloaded whole |

- **Signed answers.** Valtry's answers carry an Ed25519 signature that is checked against keys built into the package (needs PHP's `sodium` extension), along with the nonce and the list of packages asked about. An answer that fails any check is discarded.
- **Automatic fallback.** If Valtry can't be reached within 5 seconds, answers with an error, sends an answer that doesn't verify, or says its data is stale, that check uses Packagist, OSV and CISA directly, and Valtry is left alone for five minutes. The command, the report and `--json` say which path answered ("Checked 67 Composer and 38 npm packages via Valtry, signed" or "via public feeds").
- **Opt out.** Set `SECURITY_ALERTS_SOURCE=public` (or `'source' => 'public'` in the config) to never contact Valtry. `RUVELO_ADVISORIES_SOURCE=public` in the environment or `.env` does the same and wins over `SECURITY_ALERTS_SOURCE`. Both are read by the config file, so they survive `php artisan config:cache`; if you publish the config, keep its `source` line.
- Valtry doesn't log the names it is sent or pair them with your address; its privacy terms are on [the API page](https://valtry.co.uk/docs/api/advisories).

Nothing about your app is sent: no URL, no environment, no code. Requests identify themselves as `ruvelo/laravel-security-alerts`. Answers are cached (an hour for advisories, six hours for the catalogue), so running the command twice is instant; `--fresh` skips the cache. Use a mirror or Private Packagist by changing `sources.packagist.url`. HTTP goes through Laravel's `Http` facade, so the app's global HTTP options (a proxy, say) apply, and so do `Http::fake()` and `Http::preventStrayRequests()` in your tests. To use your own PSR-18 client instead, bind it to `Psr\Http\Client\ClientInterface`.

## The command

```
php artisan security-alerts:check
```

| Option | |
|---|---|
| `--fail-on=exploited` | Exit with 1 when a finding is at least this bad: `exploited`, `critical`, `high`, `medium` or `any`. Exploited findings count at every level |
| `--json` | Print the report as JSON |
| `--notify` | Remember findings and send alerts for new ones. This is what the scheduler runs; without it, the command changes nothing |
| `--fresh` | Ignore cached feeds |

Exit codes: `0` fine, `1` a finding reached `--fail-on`, `2` a lockfile or feed couldn't be read, so the answer is incomplete, `3` the check couldn't run (an unknown `--fail-on`, the migration not run for `--notify`, an internal error). With `--json`, an error prints `{"error": "..."}`.

Under the table it lists what it couldn't vouch for: **Ignored** findings, packages **Not checked** (installed from git, a path or a link, so not comparable with advisories) and **Notes** (an advisory without readable affected versions, a lockfile it doesn't read, `vendor/` differing from `composer.lock`). They don't change the exit code; `--json` has them all. A KEV finding whose CISA due date has passed says "overdue since" that date, and a malicious package (an OSV `MAL-` record) says "Malicious package: remove it" and ranks with exploited ones.

In GitHub Actions, after `composer install`:

```yaml
- run: php artisan security-alerts:check --fail-on=exploited
```

## How it remembers

What it has seen lives in one small table, `security_alerts` (the migration loads automatically). A table rather than the cache, because deploys often run `cache:clear`, and a cleared cache would send every old alert again. It also gives each finding a history: when it was first seen, when it was sent, when it became exploited, when it was fixed.

A finding is one advisory on one package. It's **new** the first time a check sees it, or if it comes back after being fixed. It's **exploited** the first time the check sees its CVE in CISA's catalogue. It's **resolved** when a complete check of its ecosystem no longer finds it, and its package wasn't listed as not checked or named in a note (installed from git, say, which proves nothing about the fix). A check that couldn't read a lockfile or source is **incomplete**: it resolves nothing, and it never passes for all clear. `SecurityAlerts::lastCheck()` keeps when the last complete check ran; the weekly digest states it, the health check warns and then fails, and after three incomplete scheduled checks in a row one "couldn't check" notification goes out. Alerts that couldn't be sent (no one configured yet, mail down) wait for the next check. Each recipient and channel is sent to on its own: if Slack's webhook is broken, the mail still goes out and isn't sent again the next day; only Slack is tried again, with what it missed. Failed sends are reported to your exception handler, and never stop the check.

## Configuration

Everything works without configuration. To change the defaults:

```
php artisan vendor:publish --tag=security-alerts-config
```

| Key | Default | |
|---|---|---|
| `notify.mail` | `[]` (`SECURITY_ALERTS_MAIL`, comma-separated) | Who gets the email |
| `notify.slack` | `null` (`SECURITY_ALERTS_SLACK_WEBHOOK`) | An incoming webhook URL |
| `notify.via` | `['mail']` | Channels for the notifiables you register with `SecurityAlerts::notifyUsing()` |
| `notify.min_severity` | `null` (`SECURITY_ALERTS_MIN_SEVERITY`) | Skip new findings below `critical`, `high`, `medium` or `low`. Exploited ones are always sent |
| `schedule.enabled` | `true` (`SECURITY_ALERTS_SCHEDULE`) | Schedule the daily check |
| `schedule.time`, `schedule.timezone` | `null` (`SECURITY_ALERTS_TIME`), app timezone | When. Null picks a minute between 07:00 and 07:59 from a hash of the app's key; an hour alone (`05`) does the same in that hour; `05:30` is used exactly |
| `incomplete.notify_after` | `3` | After this many scheduled checks in a row couldn't check everything, send one "couldn't check" notification (`CheckIncomplete`). Sent again only after a complete check. `0` turns it off |
| `incomplete.fail_after_days` | `3` | The health check fails once no check has been complete for this many days |
| `digest.enabled` | `false` (`SECURITY_ALERTS_DIGEST`) | A weekly email of everything still open, even when nothing changed |
| `digest.day`, `digest.time` | `monday`, `08:00` | When |
| `composer.lockfile` | `base_path('composer.lock')` | |
| `composer.include_dev` | `false` | Whether Composer's dev packages are checked. **`null` is recommended**: they're checked when they are installed (`vendor/composer/installed.json` says so), as on a server deployed without `--no-dev`, where a dev tool can be exploited (Ignition's CVE-2021-3129 is in CISA's catalogue). `true` always checks them |
| `npm.enabled` | `true` | Check the JavaScript lockfile when there is one |
| `npm.lockfile` | `null` | The first of `npm-shrinkwrap.json`, `package-lock.json` and `bun.lock` in `base_path()`, as npm prefers the shrinkwrap. Or a path to one |
| `npm.include_dev` | `true` | Laravel apps list axios, Alpine and friends as devDependencies because Vite bundles them, so they count |
| `ignore` | `[]` | Advisories to live with: `['id' => 'CVE-...', 'reason' => '...', 'until' => 'YYYY-MM-DD']`. See [Ignoring an advisory](#ignoring-an-advisory) |
| `source` | `valtry` | `valtry` or `public` (`SECURITY_ALERTS_SOURCE`) |
| `valtry_url` | Valtry's Advisory API | |
| `sources.packagist.url`, `sources.osv.url`, `sources.kev.url` | the public feeds | For mirrors |
| `sources.kev.enabled` | `true` | Download CISA's catalogue; Valtry's answers carry the exploited verdict regardless |
| `cache.store` | `null` (`SECURITY_ALERTS_CACHE_STORE`) | Your default store when null |
| `cache.advisories_ttl`, `cache.kev_ttl`, `cache.osv_details_ttl` | 1 hour, 6 hours, 1 week | In seconds |
| `http.timeout`, `http.tries` | `15`, `2` | Per request |
| `table` | `security_alerts` | |
| `run_migrations` | `true` | Set to false after `vendor:publish --tag=security-alerts-migrations` to run your own copy |
| `mcp.*` | off | See [MCP](#mcp-for-ai-agents) |

## Ignoring an advisory

Sometimes a finding doesn't apply (the vulnerable code is never reached) or the fix has to wait. Ignore it with a reason and, best, a date to look again:

```php
// config/security-alerts.php
'ignore' => [
    ['id' => 'CVE-2025-54068', 'reason' => 'Only behind the admin SSO', 'until' => '2027-03-31'],
],
```

`id` is an advisory id, a CVE or a GHSA id. composer.json's `config.audit.ignore`, the list `composer audit` reads, counts too, in either form (a list of ids, or ids with reasons). An ignored finding is listed under **Ignored** by the command and under `ignored` in `--json`, never hidden; it isn't alerted, and its alert is closed without a "resolved" event. Once `until` has passed, it is a new finding again, with a note saying the ignore ended.

## Customising the look

The email is a standard Laravel Markdown mail, so it uses your app's mail theme. To change its wording or layout:

```
php artisan vendor:publish --tag=security-alerts-views
```

and edit `resources/views/vendor/security-alerts/mail/alerts.blade.php` (the Pulse card's view is next to it). To replace the notification altogether, listen to the events and send your own.

### Translations

The mail, Slack and incomplete-check notifications and the Pulse card follow the app's locale (or the person's, for a notifiable with `HasLocalePreference`). They ship in English; to translate them or change a word, publish the strings to `lang/vendor/security-alerts/{locale}/alerts.php`:

```
php artisan vendor:publish --tag=security-alerts-lang
```

Severity names and advisory titles come from the advisory data and stay as they are.

## For developers

### PHP API

```php
use Ruvelo\SecurityAlerts\SecurityAlerts;

$report = SecurityAlerts::scan();       // what's vulnerable now; saves and sends nothing
$report->findings;                      // list<Finding>, exploited first, then by severity
$report->exploited();                   // the ones in CISA's catalogue
$report->counts();                      // ['exploited' => 1, 'critical' => 2, 'high' => 4, ...]
$report->isComplete();                  // false if a lockfile or feed failed; see $report->problems

$result = SecurityAlerts::check();      // scan, remember, fire events, send one notification
$result->found;                         // new SecurityAlert models
$result->exploited;                     // newly known to be exploited
$result->resolved;                      // no longer installed

SecurityAlerts::open();                 // open alerts, worst first, from the database: no network
SecurityAlerts::lastCheck();            // ['checked_at' => CarbonImmutable, 'findings' => 13, ...] or null
SecurityAlerts::sendDigest();           // the weekly digest, now

// AppServiceProvider::boot(): also notify your admins, through notify.via
SecurityAlerts::notifyUsing(fn () => User::where('is_admin', true)->get());
```

| `Finding` | Type | |
|---|---|---|
| `package`, `installed` | `string` | `livewire/livewire`, `3.6.2` |
| `ecosystem` | `Ecosystem` | `Composer` or `Npm` |
| `advisoryId`, `title`, `link`, `cve` | `string`, `?string` | `PKSA-…` (Packagist) or `GHSA-…` (OSV) |
| `severity` | `Severity` | `Critical`, `High`, `Medium`, `Low`, `NotRated` (older advisories have none; 1.0 called it `Unknown`) |
| `fixedIn` | `?string` | `3.6.4`, `>2.10.1`, or null when no fix is known |
| `exploited` | `?KevEntry` | `cve`, `name`, `dateAdded`, `dueDate`, `ransomware` |
| `isDev` | `bool` | A dev dependency |

These classes now live in `ruvelo/security-advisories` (`Ruvelo\SecurityAdvisories\Finding`, `Report`, `Severity`, `Ecosystem`, `KevEntry`, `Threshold`); the old `Ruvelo\SecurityAlerts\...` names still resolve. `dateAdded` and `dueDate` are `DateTimeImmutable`. `Report::$source` is `valtry`, `public` or `mixed`.

`Report` and `Finding` are `JsonSerializable`; `--json` prints the report with `version` added beside `installed` on each finding:

```json
{
    "checked_at": "2026-10-12T07:00:00+00:00",
    "clean": false,
    "complete": true,
    "packages": { "composer": 67, "npm": 38 },
    "counts": { "exploited": 1, "critical": 2, "high": 4, "medium": 5, "low": 1 },
    "problems": [],
    "source": "valtry",
    "sources": { "composer": "valtry", "npm": "valtry" },
    "findings": [
        {
            "key": "composer:livewire/livewire:PKSA-g5js-3ypd-k2kr",
            "ecosystem": "composer",
            "package": "livewire/livewire",
            "version": "3.6.2",
            "installed": "3.6.2",
            "dev": false,
            "advisory_id": "PKSA-g5js-3ypd-k2kr",
            "title": "Livewire is vulnerable to remote command execution during component property update hydration",
            "severity": "critical",
            "link": "https://github.com/advisories/GHSA-29cq-5w36-x7w3",
            "cve": "CVE-2025-54068",
            "fixed_in": "3.6.4",
            "affected_versions": ">=3.0.0-beta.1,<3.6.4",
            "reported_at": "2025-07-17 20:26:45",
            "exploited": true,
            "kev": { "cve": "CVE-2025-54068", "name": "Laravel Livewire Code Injection Vulnerability", "date_added": "2026-03-20", "due_date": "2026-04-03", "ransomware": false }
        }
    ]
}
```

The `Ruvelo\SecurityAlerts\Models\SecurityAlert` model is the stored finding (scopes `open()`, `exploited()`, `worstFirst()`; `present()` gives the same shape plus `first_seen_at`, `last_seen_at`, `resolved_at`). Only `SecurityAlerts::check()` writes it; writing to it yourself would break "send once".

### Events

| Event | Fires when | Has |
|---|---|---|
| `VulnerabilityFound` | A check sees a finding for the first time, or again after it was fixed | `$alert` |
| `VulnerabilityExploited` | A finding's CVE is in CISA's catalogue for the first time, new or not | `$alert` |
| `VulnerabilityResolved` | A complete check no longer finds it | `$alert` |

```php
Event::listen(VulnerabilityExploited::class, fn ($event) => Incident::open("Patch {$event->alert->package} today"));
```

### Exceptions

`NotInstalled` (the migration hasn't run) extends `Ruvelo\SecurityAlerts\Exceptions\SecurityAlertsException`. The others come from the core and extend `Ruvelo\SecurityAdvisories\Exceptions\SecurityAdvisoriesException`, not `SecurityAlertsException`: `PackagesUnreadable` (1.x's `LockfileUnreadable`, which still resolves to it), `SourceUnavailable` (with `$source`) and `InvalidThreshold`. Catch both base classes, or `Throwable`. `scan()` and `check()` turn lockfile and feed failures into `$report->problems` rather than throwing.

### Laravel Pulse

With [Pulse](https://pulse.laravel.com) installed, add the card to `resources/views/vendor/pulse/dashboard.blade.php`:

```blade
<livewire:security-alerts cols="4" rows="2" />
```

It lists open alerts, exploited first, from the table: it never calls a feed.

### Health checks

With [spatie/laravel-health](https://github.com/spatie/laravel-health):

```php
use Ruvelo\SecurityAlerts\Integrations\Health\SecurityAlertsCheck;

Health::checks([
    SecurityAlertsCheck::new(),                       // fails on exploited, warns from high
    // ->warnFrom('medium')->failFrom('critical')->staleAfterHours(48)
]);
```

It also warns when no check has run for 48 hours, which usually means the scheduler stopped, and when the last check was incomplete (a lockfile or source couldn't be read). It fails once no check has been complete for 3 days (`incomplete.fail_after_days`, or `->failAfterDaysIncomplete(7)`).

### MCP for AI agents

With [`laravel/mcp`](https://laravel.com/docs/mcp) installed and `SECURITY_ALERTS_MCP=true`, agents get a read-only `list_security_alerts` tool (filters: `exploited_only`, `min_severity`) through `php artisan mcp:start security-alerts`. Set `mcp.path` to serve it over HTTP too, behind `mcp.middleware` (`auth:sanctum` by default). When your app defines a `view-security-alerts` gate (the one the [Filament plugin](https://github.com/Ruvelo/filament-security-alerts) uses), the HTTP endpoint also needs it to allow the signed-in user, or answers 403:

```php
Gate::define('view-security-alerts', fn (User $user) => $user->is_admin);
```

Without the gate, whoever `mcp.middleware` lets in can call it, as before.

### Laravel Boost

If your app uses [Laravel Boost](https://laravel.com/docs/boost), `php artisan boost:install` picks up this package's guidelines, so your coding agent runs the check after updating dependencies, fixes exploited findings first, and doesn't write to the alerts table or call the feeds itself.

### In your tests

The package's HTTP goes through the `Http` facade, so `Http::preventStrayRequests()` catches a test that would reach a feed. Fake them with `Http::fake()`: URLs under `valtry.co.uk/api/advisories/` (the default source; or set `security-alerts.source` to `public` in your tests), `packagist.org/api/security-advisories/`, `api.osv.dev/v1/` and `www.cisa.gov/`. Use the factory for anything that reads alerts:

```php
use Ruvelo\SecurityAlerts\Models\SecurityAlert;

SecurityAlert::factory()->exploited()->forPackage('livewire/livewire', '3.6.2')->create();
SecurityAlert::factory()->severity(Severity::High)->create();
SecurityAlert::factory()->resolved()->create();
SecurityAlert::factory()->pending()->create();   // not yet sent
```

## Contributing

Pull requests are welcome. Clone, `composer install`, then `composer check` runs code style (Pint), static analysis (PHPStan level 8) and the tests, exactly as CI does. The tests never touch the network: feeds are answered from recorded responses in `tests/fixtures`. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [changelog](CHANGELOG.md).

The demo and screenshots are built from the package itself: `composer demo` writes the static demo into `build/`, and `demo/screenshots.sh` regenerates `art/`.

## Credits

Built by [François Bultez](https://github.com/francoisbultez) at [Valtry](https://valtry.co.uk/?utm_source=ruvelo&utm_medium=github&utm_campaign=laravel-security-alerts), the website security scanner, and everyone who [contributes](https://github.com/Ruvelo/laravel-security-alerts/graphs/contributors).

Advisories come from [Packagist](https://packagist.org) (and through it the [GitHub Advisory Database](https://github.com/advisories) and [FriendsOfPHP/security-advisories](https://github.com/FriendsOfPHP/security-advisories)), [OSV.dev](https://osv.dev) and [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Thanks to everyone who maintains them.

## License

MIT. See [LICENSE](LICENSE).
