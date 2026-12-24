<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Notifications;

use Carbon\CarbonImmutable;
use Illuminate\Support\Collection;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;

/**
 * Everything still open, once a week, even if nothing changed. Off by
 * default: turn it on with SECURITY_ALERTS_DIGEST=true.
 */
class WeeklyDigest extends AlertsNotification
{
    /**
     * @param  Collection<int, SecurityAlert>  $alerts  Worst first
     * @param  array{checked_at: CarbonImmutable, complete: bool, problems: list<string>, notes: list<string>, unchecked: int, last_complete_at: CarbonImmutable|null}|null  $lastCheck  What SecurityAlerts::lastCheck() gives
     */
    public function __construct(Collection $alerts, public readonly ?array $lastCheck = null)
    {
        parent::__construct($alerts, $lastCheck['notes'] ?? [], $lastCheck['unchecked'] ?? 0);
    }

    /**
     * When the alerts were last known to be complete, and what failed since.
     */
    public function checkLine(): string
    {
        $last = $this->lastCheck;

        if ($last === null) {
            return 'No check has run yet, or the cache was cleared: these alerts may be out of date.';
        }

        if ($last['complete']) {
            return 'As of the last check, on '.$last['checked_at']->format('j F Y').'.';
        }

        return ($last['last_complete_at'] !== null ? 'The last complete check was on '.$last['last_complete_at']->format('j F Y') : 'No check has been complete yet')
            .'; the latest, on '.$last['checked_at']->format('j F Y').', couldn\'t check everything: '.implode(' ', $last['problems']);
    }

    public function subject(): string
    {
        return $this->appName().': '.($this->alerts->isEmpty()
            ? 'no known vulnerabilities this week'
            : $this->alerts->count().' open '.($this->alerts->count() === 1 ? 'vulnerability' : 'vulnerabilities').' this week');
    }

    protected function heading(): string
    {
        return $this->alerts->isEmpty()
            ? 'No known vulnerabilities'
            : self::plural($this->alerts->count(), 'One open vulnerability', 'open vulnerabilities');
    }

    protected function intro(): string
    {
        if ($this->alerts->isEmpty()) {
            return 'The last check found no published advisory for the packages '.$this->appName().' has installed. '.$this->checkLine();
        }

        $exploited = $this->exploited()->count();

        return 'Still installed in '.$this->appName().' as of the last check'
            .($exploited > 0 ? ', '.self::plural($exploited, 'one of them', 'of them').' exploited in the wild' : '').'. '.$this->checkLine();
    }
}
