## ruvelo/laravel-security-alerts

Watches the app's installed Composer and npm packages for published security advisories (through Valtry's signed Advisory API by default, or Packagist, the source `composer audit` uses, and OSV.dev for the JavaScript lockfile), and marks the ones CISA lists as exploited in the wild. A daily scheduled check remembers what it has seen in the `security_alerts` table and alerts once per new finding, and once more if a known finding becomes exploited.

### Checking from the command line

@verbatim
<code-snippet name="Check for vulnerabilities" lang="bash">
php artisan security-alerts:check                      # table, exploited first; changes nothing
php artisan security-alerts:check --fail-on=exploited  # exit 1 in CI when an installed flaw is exploited (or: critical, high, medium, any)
php artisan security-alerts:check --json               # the report as JSON
php artisan security-alerts:check --notify             # what the scheduler runs: remember findings and send alerts for new ones
php artisan security-alerts:check --fresh              # skip the cached feeds
</code-snippet>
@endverbatim

To accept a finding for now, add it to the config's `ignore` list (`['id' => 'CVE-...', 'reason' => '...', 'until' => 'YYYY-MM-DD']`) or composer.json's `config.audit.ignore`, with a reason; never delete its alert row. Ignored findings are still listed, and alert again after `until`.

Exit codes: `0` fine, `1` a finding reached `--fail-on`, `2` a lockfile or feed couldn't be read, so the answer is incomplete, `3` the check couldn't run (an unknown `--fail-on`, the migration not run for `--notify`, an internal error). With `--json`, an error prints `{"error": "..."}`. After updating a dependency, run `security-alerts:check` to confirm the finding is gone. Fix exploited findings first; `fixed_in` is the version to update to (`>2.10.1` means "the first release after 2.10.1").

### PHP API

Use the static `Ruvelo\SecurityAlerts\SecurityAlerts` class. Don't call Valtry, Packagist, OSV or CISA yourself, and don't parse `composer.lock` by hand.

@verbatim
<code-snippet name="Scan, check and read alerts" lang="php">
use Ruvelo\SecurityAlerts\SecurityAlerts;

$report = SecurityAlerts::scan();          // Report: findings worst first; saves and sends nothing
$report->exploited();                      // list<Finding> in CISA's catalogue
$report->isComplete();                     // false if a lockfile or feed couldn't be read; see $report->problems

$result = SecurityAlerts::check();         // scan + remember + events + one notification for what's new
$result->found; $result->exploited; $result->resolved;   // collections of SecurityAlert models

SecurityAlerts::open();                    // open SecurityAlert models, exploited first; database only, no network
SecurityAlerts::lastCheck();               // ['checked_at' => CarbonImmutable, 'findings' => 13, ...] or null
</code-snippet>
@endverbatim

- A `Finding` (`Ruvelo\SecurityAdvisories\Finding`) has `package`, `installed`, `ecosystem` (`Ecosystem::Composer|Npm`), `advisoryId`, `title`, `severity` (`Severity::Critical|High|Medium|Low|NotRated`), `cve`, `link`, `fixedIn`, `isDev`, and `exploited` (a `KevEntry` with `dateAdded`, `dueDate`, `ransomware`, or null). `isExploited()`.
- `Ruvelo\SecurityAlerts\Models\SecurityAlert` rows are written only by `SecurityAlerts::check()`. Never insert or update them yourself: that would break "alert once". Scopes: `open()`, `exploited()`, `worstFirst()`.
- Exceptions: `Ruvelo\SecurityAlerts\Exceptions\NotInstalled` (run the migration) extends `SecurityAlertsException`; `PackagesUnreadable`, `SourceUnavailable` and `InvalidThreshold` are the core's and extend `Ruvelo\SecurityAdvisories\Exceptions\SecurityAdvisoriesException` instead. `scan()` turns lockfile and feed failures into `$report->problems` instead of throwing.

### Notifications and events

Mail and Slack are configured in `.env`; no code needed:

@verbatim
<code-snippet name="Who hears about it" lang="php">
// .env
// SECURITY_ALERTS_MAIL=ops@example.com,cto@example.com
// SECURITY_ALERTS_SLACK_WEBHOOK=https://hooks.slack.com/services/...   (needs laravel/slack-notification-channel)

// AppServiceProvider::boot(): also notify your own notifiables, through config('security-alerts.notify.via')
SecurityAlerts::notifyUsing(fn () => User::where('is_admin', true)->get());

// React to anything with events (each fires once per change)
Event::listen(\Ruvelo\SecurityAlerts\Events\VulnerabilityExploited::class, fn ($event) => Pager::page($event->alert->package));
</code-snippet>
@endverbatim

Events carry `$event->alert` (a `SecurityAlert`): `VulnerabilityFound` (new), `VulnerabilityExploited` (newly known to be exploited, new or not), `VulnerabilityResolved` (no longer installed). The notifications are `Notifications\VulnerabilitiesFound`, `Notifications\WeeklyDigest` (opt-in, `SECURITY_ALERTS_DIGEST=true`) and `Notifications\CheckIncomplete` (once, after `incomplete.notify_after` incomplete scheduled checks in a row).

### Scheduling

The package schedules `security-alerts:check --notify` daily itself, at a minute between 07:00 and 07:59 fixed per app (`SECURITY_ALERTS_TIME=05` for another hour, `05:30` for an exact time, or `SECURITY_ALERTS_SCHEDULE=false` to turn it off). Don't add it to `routes/console.php` again. Laravel's scheduler must be running.

### Optional integrations

- Laravel Pulse: add `<livewire:security-alerts cols="4" rows="2" />` to `resources/views/vendor/pulse/dashboard.blade.php`.
- spatie/laravel-health: `Health::checks([\Ruvelo\SecurityAlerts\Integrations\Health\SecurityAlertsCheck::new()])`; fails on exploited, warns from high (`->warnFrom('medium')`, `->failFrom('critical')`) when no check ran for 48 hours, and on an incomplete check (failing after `incomplete.fail_after_days`, 3).
- laravel/mcp: with `SECURITY_ALERTS_MCP=true`, agents get a read-only `list_security_alerts` tool (`php artisan mcp:start security-alerts`); the HTTP endpoint checks the `view-security-alerts` gate when the app defines it.

### Tests

Never let tests reach the feeds. The package sends through the `Http` facade, so `Http::preventStrayRequests()` catches it; fake them with `Http::fake()` (URLs under `valtry.co.uk/api/advisories/`, `packagist.org/api/security-advisories/`, `api.osv.dev/v1/`, `www.cisa.gov/`), or set `security-alerts.source` to `public` and fake only the public feeds. For code that reads alerts, use the factory:

@verbatim
<code-snippet name="Alerts in tests" lang="php">
use Ruvelo\SecurityAlerts\Models\SecurityAlert;

SecurityAlert::factory()->exploited()->forPackage('livewire/livewire', '3.6.2')->create();
SecurityAlert::factory()->severity(\Ruvelo\SecurityAdvisories\Severity::High)->create();
SecurityAlert::factory()->resolved()->create();
SecurityAlert::factory()->pending()->create();   // not yet notified
</code-snippet>
@endverbatim

Config (`config/security-alerts.php`, publish with `--tag=security-alerts-config`): `notify.*` (`mail`, `slack`, `via`, `min_severity`), `schedule.*`, `digest.*`, `composer.*` and `npm.*` (`lockfile`, `include_dev`), `ignore`, `source` (`valtry` or `public`; `SECURITY_ALERTS_SOURCE=public` never contacts Valtry), `valtry_url`, `sources.*.url`, `sources.kev.enabled`, `cache.*`, `http.*`, `table`, `run_migrations`, `mcp.*`.
