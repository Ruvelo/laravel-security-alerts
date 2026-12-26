<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Notifications;

/**
 * Sent after a check that found new vulnerabilities, or learned that known
 * ones are now exploited in the wild. Each alert is sent once.
 */
class VulnerabilitiesFound extends AlertsNotification
{
    public function subject(): string
    {
        $exploited = $this->exploited();

        if ($exploited->isNotEmpty()) {
            return self::t('found.subject_exploited', ['app' => $this->appName(), 'package' => (string) $exploited->value('package')], $exploited->count());
        }

        return self::t('found.subject', ['app' => $this->appName(), 'package' => (string) $this->alerts->value('package')], $this->alerts->count());
    }

    protected function heading(): string
    {
        $exploited = $this->exploited()->count();

        return $exploited > 0
            ? self::t('found.heading_exploited', ['app' => $this->appName()], $exploited)
            : self::t('found.heading', ['app' => $this->appName()], $this->alerts->count());
    }

    protected function intro(): string
    {
        $exploited = $this->exploited()->count();
        $others = $this->others()->count();

        $text = $exploited > 0
            ? self::t('found.intro_exploited', count: $exploited)
            : self::t('found.intro', ['app' => $this->appName()]);

        if ($exploited > 0 && $others > 0) {
            $text .= ' '.self::t('found.intro_others', count: $others);
        }

        return $text;
    }

    protected function footer(): string
    {
        return self::t('found.footer');
    }
}
