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
            return self::t('digest.no_check');
        }

        if ($last['complete']) {
            return self::t('digest.as_of', ['date' => $last['checked_at']->translatedFormat('j F Y')]);
        }

        return self::t('digest.latest_incomplete', [
            'last' => $last['last_complete_at'] !== null
                ? self::t('digest.last_complete', ['date' => $last['last_complete_at']->translatedFormat('j F Y')])
                : self::t('digest.never_complete'),
            'date' => $last['checked_at']->translatedFormat('j F Y'),
            'problems' => implode(' ', $last['problems']),
        ]);
    }

    public function subject(): string
    {
        return $this->alerts->isEmpty()
            ? self::t('digest.subject_none', ['app' => $this->appName()])
            : self::t('digest.subject', ['app' => $this->appName()], $this->alerts->count());
    }

    protected function heading(): string
    {
        return $this->alerts->isEmpty()
            ? self::t('digest.heading_none')
            : self::t('digest.heading', count: $this->alerts->count());
    }

    protected function intro(): string
    {
        if ($this->alerts->isEmpty()) {
            return self::t('digest.intro_none', ['app' => $this->appName(), 'check' => $this->checkLine()]);
        }

        $exploited = $this->exploited()->count();

        return self::t('digest.intro', [
            'app' => $this->appName(),
            'exploited' => $exploited > 0 ? self::t('digest.exploited', count: $exploited) : '',
            'check' => $this->checkLine(),
        ]);
    }
}
