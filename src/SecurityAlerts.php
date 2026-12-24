<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts;

use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use LogicException;
use Ruvelo\SecurityAdvisories\Note;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAlerts\Exceptions\NotInstalled;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;
use Ruvelo\SecurityAlerts\Notifications\CheckIncomplete;

/**
 * The package's API.
 *
 *     SecurityAlerts::scan();       // what's vulnerable right now; changes nothing
 *     SecurityAlerts::check();      // scan, remember, fire events, notify: what the scheduler runs
 *     SecurityAlerts::open();       // open alerts as of the last check, worst first; no network
 */
final class SecurityAlerts
{
    public const LAST_CHECK_KEY = 'security-alerts:last-check';

    /**
     * Reads the lockfiles and asks the advisory sources. Saves nothing and
     * sends nothing, so it's safe anywhere, CI included.
     */
    public static function scan(bool $fresh = false): Report
    {
        return app(Scanner::class)->scan($fresh);
    }

    /**
     * Scans, records what changed since the last check, fires
     * VulnerabilityFound, VulnerabilityExploited and VulnerabilityResolved,
     * and sends one notification for everything new.
     *
     * @throws NotInstalled When the migration hasn't run
     */
    public static function check(bool $fresh = false, bool $notify = true): CheckResult
    {
        $report = self::scan($fresh);
        $changes = app(Recorder::class)->record($report);
        $notified = $notify ? app(Notifier::class)->sendPending($report) : 0;

        $last = self::rememberLastCheck($report, $notify);

        // A check that keeps failing mustn't look like all clear: say so, once.
        $after = (int) config('security-alerts.incomplete.notify_after', 3);
        if ($notify && $after > 0 && ! $last['complete'] && $last['incomplete_runs'] >= $after && ! $last['incomplete_notified']) {
            if (app(Notifier::class)->sendToAll(new CheckIncomplete($last))) {
                self::cache()->forever(self::LAST_CHECK_KEY, ['incomplete_notified' => true] + (array) self::cache()->get(self::LAST_CHECK_KEY));
            }
        }

        return new CheckResult($report, $changes['found'], $changes['exploited'], $changes['resolved'], $notified);
    }

    /**
     * Open alerts as of the last check, exploited first. Reads the database
     * only: fast enough for a dashboard or a health check.
     *
     * @return Collection<int, SecurityAlert>
     */
    public static function open(): Collection
    {
        return SecurityAlert::query()->open()->worstFirst()->get();
    }

    /**
     * Sends the weekly digest of open alerts now.
     *
     * @return Collection<int, SecurityAlert> The alerts it listed
     */
    public static function sendDigest(): Collection
    {
        return app(Notifier::class)->sendDigest();
    }

    /**
     * Who else hears about alerts, besides the configured mail and Slack:
     *
     *     SecurityAlerts::notifyUsing(fn () => User::where('is_admin', true)->get());
     *
     * They're sent through the channels in `security-alerts.notify.via`.
     *
     * @param  (Closure(): iterable<object>)|null  $callback
     */
    public static function notifyUsing(?Closure $callback): void
    {
        Notifier::using($callback);
    }

    /**
     * The report as JSON-ready data: the core's shape, plus `version` (the
     * installed version, as 1.0 called it) on each finding.
     *
     * @return array<string, mixed>
     */
    public static function toArray(Report $report): array
    {
        $data = $report->toArray();
        $data['findings'] = array_map(fn (array $finding): array => ['version' => $finding['installed']] + $finding, $data['findings']);

        return $data;
    }

    /**
     * Where a report's advisories came from, in words: "Valtry, signed" or
     * "public feeds" (both when ecosystems differed). With $via, "via ..." for a sentence.
     */
    public static function sourceLabel(Report $report, bool $via = false): string
    {
        $label = match ($report->source) {
            'valtry' => 'Valtry, signed',
            'mixed' => 'Valtry, signed, and public feeds',
            default => 'public feeds',
        };

        return $via ? 'via '.$label : $label;
    }

    /**
     * When the last check ran and what it found, or null if it never has
     * (or the cache was cleared since). `complete` is false when a lockfile
     * or source failed (`problems` says which); `last_complete_at` is when a
     * check last covered everything, `incomplete_since` when the current run
     * of incomplete checks began, and `incomplete_runs` how many scheduled
     * (--notify) checks in a row were incomplete.
     *
     * @return array{checked_at: CarbonImmutable, packages: int, findings: int, exploited: int, complete: bool, problems: list<string>, notes: list<string>, unchecked: int, last_complete_at: CarbonImmutable|null, incomplete_since: CarbonImmutable|null, incomplete_runs: int, incomplete_notified: bool}|null
     */
    public static function lastCheck(): ?array
    {
        $data = self::cache()->get(self::LAST_CHECK_KEY);

        return is_array($data) ? self::readLastCheck($data) : null;
    }

    /**
     * @param  array<mixed>  $data
     * @return array{checked_at: CarbonImmutable, packages: int, findings: int, exploited: int, complete: bool, problems: list<string>, notes: list<string>, unchecked: int, last_complete_at: CarbonImmutable|null, incomplete_since: CarbonImmutable|null, incomplete_runs: int, incomplete_notified: bool}|null
     */
    private static function readLastCheck(array $data): ?array
    {
        if (! is_string($data['checked_at'] ?? null)) {
            return null;
        }

        $date = fn (mixed $value): ?CarbonImmutable => is_string($value) && $value !== '' ? CarbonImmutable::parse($value) : null;
        $strings = fn (mixed $value): array => is_array($value) ? array_values(array_filter($value, 'is_string')) : [];
        $complete = (bool) ($data['complete'] ?? false);

        return [
            'checked_at' => CarbonImmutable::parse($data['checked_at']),
            'packages' => (int) ($data['packages'] ?? 0),
            'findings' => (int) ($data['findings'] ?? 0),
            'exploited' => (int) ($data['exploited'] ?? 0),
            'complete' => $complete,
            'problems' => $strings($data['problems'] ?? null),
            'notes' => $strings($data['notes'] ?? null),
            'unchecked' => (int) ($data['unchecked'] ?? 0),
            // Written before 2.2: a complete check was the last complete one.
            'last_complete_at' => $date($data['last_complete_at'] ?? ($complete ? $data['checked_at'] : null)),
            'incomplete_since' => $date($data['incomplete_since'] ?? null),
            'incomplete_runs' => (int) ($data['incomplete_runs'] ?? 0),
            'incomplete_notified' => (bool) ($data['incomplete_notified'] ?? false),
        ];
    }

    private static function cache(): Repository
    {
        $store = config('security-alerts.cache.store');

        return Cache::store(is_string($store) && $store !== '' ? $store : null);
    }

    /**
     * @return array{checked_at: CarbonImmutable, packages: int, findings: int, exploited: int, complete: bool, problems: list<string>, notes: list<string>, unchecked: int, last_complete_at: CarbonImmutable|null, incomplete_since: CarbonImmutable|null, incomplete_runs: int, incomplete_notified: bool}
     */
    private static function rememberLastCheck(Report $report, bool $scheduled): array
    {
        $previous = self::lastCheck();
        $now = CarbonImmutable::now();
        $complete = $report->isComplete();

        $data = [
            'checked_at' => $now->toIso8601String(),
            'packages' => $report->packageCount(),
            'findings' => count($report->findings),
            'exploited' => count($report->exploited()),
            'complete' => $complete,
            'problems' => $report->problems,
            'notes' => array_slice(array_map(fn (Note $note): string => $note->message, $report->notes), 0, 20),
            'unchecked' => count($report->unchecked),
            'last_complete_at' => ($complete ? $now : $previous['last_complete_at'] ?? null)?->toIso8601String(),
            'incomplete_since' => $complete ? null : ($previous['incomplete_since'] ?? $now)->toIso8601String(),
            'incomplete_runs' => $complete ? 0 : ($previous['incomplete_runs'] ?? 0) + ($scheduled ? 1 : 0),
            'incomplete_notified' => ! $complete && ($previous['incomplete_notified'] ?? false),
        ];
        self::cache()->forever(self::LAST_CHECK_KEY, $data);

        return self::readLastCheck($data) ?? throw new LogicException('Unreachable: checked_at is set.');
    }
}
