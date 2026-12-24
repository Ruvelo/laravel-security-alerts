<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts;

use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Slack\SlackMessage;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Notification as NotificationFacade;
use Ruvelo\SecurityAdvisories\Note;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;
use Ruvelo\SecurityAlerts\Notifications\VulnerabilitiesFound;
use Ruvelo\SecurityAlerts\Notifications\WeeklyDigest;
use Throwable;

/**
 * Sends what hasn't been sent, to whoever the config and the app name.
 *
 * @internal Use SecurityAlerts::check() and SecurityAlerts::sendDigest()
 */
class Notifier
{
    /** @var (Closure(): iterable<object>)|null */
    private static ?Closure $notifiables = null;

    /**
     * @param  (Closure(): iterable<object>)|null  $callback
     */
    public static function using(?Closure $callback): void
    {
        self::$notifiables = $callback;
    }

    /** Cache key: deliveries that failed, by route, with the alerts they still owe. */
    public const UNDELIVERED_KEY = 'security-alerts:undelivered';

    /**
     * Sends open alerts nobody has heard about yet, then marks them sent.
     * Each recipient and channel is sent to on its own: when one fails (a
     * broken Slack webhook), the others still get it, the alerts are marked
     * sent, and only the failed one is tried again with the next check. If
     * every delivery fails, or no one is configured, they stay pending.
     */
    public function sendPending(?Report $report = null): int
    {
        $alerts = SecurityAlert::query()->open()
            ->where(fn ($query) => $query->whereNull('notified_at')
                ->orWhere(fn ($query) => $query->whereNotNull('exploited_at')->whereNull('exploited_notified_at')))
            ->worstFirst()
            ->get();

        $minimum = Severity::tryFrom(strtolower((string) (is_string($min = config('security-alerts.notify.min_severity')) ? $min : '')));
        if ($minimum !== null) {
            $alerts = $alerts->filter(fn (SecurityAlert $alert): bool => $alert->isExploited() || $alert->severity->atLeast($minimum))->values();
        }

        $deliveries = $this->deliveries();
        $owed = $this->undelivered(array_keys($deliveries));

        if ($deliveries === [] || ($alerts->isEmpty() && $owed === [])) {
            return 0;
        }

        $owedAlerts = SecurityAlert::query()->open()->whereKey(array_merge(...array_values($owed) ?: [[]]))->get()->keyBy('id');
        $delivered = false;
        $failed = [];

        foreach ($deliveries as $route => [$notifiable, $channel]) {
            // What's new for everyone, then what this route missed last time.
            $batch = $alerts->merge(array_filter(array_map(fn ($id) => $owedAlerts->get($id), $owed[$route] ?? [])))
                ->unique(fn (SecurityAlert $alert) => $alert->getKey())
                ->values();

            if ($batch->isEmpty()) {
                continue;
            }

            if ($this->deliver($notifiable, $channel, new VulnerabilitiesFound($batch, ...self::caveatsOf($report)))) {
                $delivered = true;
            } else {
                $failed[$route] = $batch;
            }
        }

        if (! $delivered && $alerts->isNotEmpty()) {
            // Nobody heard: leave them pending, so every route gets them next time.
            $this->rememberUndelivered(array_map(fn (Collection $batch) => $batch->diff($alerts), $failed));

            return 0;
        }

        $this->rememberUndelivered($failed);

        $now = CarbonImmutable::now();
        $alerts->each(function (SecurityAlert $alert) use ($now): void {
            $alert->forceFill([
                'notified_at' => $alert->notified_at ?? $now,
                'exploited_notified_at' => $alert->isExploited() ? ($alert->exploited_notified_at ?? $now) : null,
            ])->save();
        });

        return $alerts->count();
    }

    /**
     * @return Collection<int, SecurityAlert> What was sent
     */
    public function sendDigest(): Collection
    {
        $alerts = SecurityAlert::query()->open()->worstFirst()->get();
        $digest = new WeeklyDigest($alerts, SecurityAlerts::lastCheck());

        foreach ($this->deliveries() as [$notifiable, $channel]) {
            $this->deliver($notifiable, $channel, $digest);
        }

        return $alerts;
    }

    /**
     * Sends one notification to whoever is configured, each delivery on its
     * own. True if at least one got through.
     */
    public function sendToAll(Notification $notification): bool
    {
        $sent = false;
        foreach ($this->deliveries() as [$notifiable, $channel]) {
            $sent = $this->deliver($notifiable, $channel, $notification) || $sent;
        }

        return $sent;
    }

    /**
     * Every recipient and channel, one by one, by a key that stays the same
     * while the route does.
     *
     * @return array<string, array{0: object, 1: string}>
     */
    public function deliveries(): array
    {
        $deliveries = [];

        foreach ($this->notifiables() as $notifiable) {
            if ($notifiable instanceof AnonymousNotifiable) {
                foreach ($notifiable->routes as $channel => $route) {
                    $deliveries[$channel.':'.md5((string) json_encode($route))] = [(new AnonymousNotifiable)->route($channel, $route), (string) $channel];
                }

                continue;
            }

            $id = method_exists($notifiable, 'getKey') ? $notifiable->getKey() : spl_object_id($notifiable);
            foreach ((new VulnerabilitiesFound(new Collection))->via($notifiable) as $channel) {
                $deliveries[$channel.':'.$notifiable::class.':'.(is_scalar($id) ? (string) $id : md5((string) json_encode($id)))] = [$notifiable, $channel];
            }
        }

        return $deliveries;
    }

    /**
     * The notes and the number of unchecked packages, for the mail.
     *
     * @return array{notes: list<string>, unchecked: int}
     */
    private static function caveatsOf(?Report $report): array
    {
        return [
            'notes' => $report === null ? [] : array_map(fn (Note $note): string => $note->message, $report->notes),
            'unchecked' => $report === null ? 0 : count($report->unchecked),
        ];
    }

    private function deliver(object $notifiable, string $channel, Notification $notification): bool
    {
        try {
            NotificationFacade::sendNow($notifiable, $notification, [$channel]);

            return true;
        } catch (Throwable $e) {
            report($e);

            return false;
        }
    }

    /**
     * Alert ids each current route still owes, from failed deliveries.
     *
     * @param  list<string>  $routes
     * @return array<string, list<int|string>>
     */
    private function undelivered(array $routes): array
    {
        $owed = $this->cache()->get(self::UNDELIVERED_KEY);

        if (! is_array($owed)) {
            return [];
        }

        $valid = [];
        foreach (array_intersect_key($owed, array_flip($routes)) as $route => $ids) {
            if (is_array($ids)) {
                $valid[(string) $route] = array_values(array_filter($ids, fn ($id): bool => is_int($id) || is_string($id)));
            }
        }

        return $valid;
    }

    /**
     * @param  array<string, Collection<int, SecurityAlert>>  $failed
     */
    private function rememberUndelivered(array $failed): void
    {
        $owed = array_filter(array_map(fn (Collection $batch): array => $batch->map(fn (SecurityAlert $alert) => $alert->getKey())->values()->all(), $failed));

        $owed === [] ? $this->cache()->forget(self::UNDELIVERED_KEY) : $this->cache()->forever(self::UNDELIVERED_KEY, $owed);
    }

    private function cache(): Repository
    {
        $store = config('security-alerts.cache.store');

        return Cache::store(is_string($store) && $store !== '' ? $store : null);
    }

    /**
     * @return list<object>
     */
    public function notifiables(): array
    {
        $notifiables = [];
        $routes = new AnonymousNotifiable;

        $mail = config('security-alerts.notify.mail');
        $mail = array_values(array_filter(is_string($mail) ? explode(',', $mail) : (is_array($mail) ? $mail : []), fn ($a): bool => is_string($a) && trim($a) !== ''));
        if ($mail !== []) {
            $routes->route('mail', array_map('trim', $mail));
        }

        $slack = config('security-alerts.notify.slack');
        if (is_string($slack) && $slack !== '') {
            if (class_exists(SlackMessage::class)) {
                $routes->route('slack', $slack);
            } else {
                logger()->warning('Security alerts: a Slack webhook is set (security-alerts.notify.slack), but laravel/slack-notification-channel is not installed. Run: composer require laravel/slack-notification-channel');
            }
        }

        if ($routes->routes !== []) {
            $notifiables[] = $routes;
        }

        if (self::$notifiables !== null) {
            foreach ((self::$notifiables)() as $notifiable) {
                $notifiables[] = $notifiable;
            }
        }

        return $notifiables;
    }
}
