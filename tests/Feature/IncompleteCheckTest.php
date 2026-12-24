<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Tests\Feature;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Ruvelo\SecurityAlerts\Integrations\Health\SecurityAlertsCheck;
use Ruvelo\SecurityAlerts\Notifications\CheckIncomplete;
use Ruvelo\SecurityAlerts\Notifications\WeeklyDigest;
use Ruvelo\SecurityAlerts\SecurityAlerts;
use Ruvelo\SecurityAlerts\Tests\TestCase;
use Spatie\Health\Enums\Status;

/**
 * A check that keeps failing must never pass for "all clear".
 */
class IncompleteCheckTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('security-alerts.notify.mail', ['maya@halyard.test']);
        $this->fakeFeeds();
    }

    private function osvDown(): void
    {
        $this->feed('api.osv.dev/*', Http::response('', 503));
    }

    public function test_the_last_check_remembers_when_it_was_last_complete(): void
    {
        $this->travelTo('2026-10-12 07:00:00');
        SecurityAlerts::check();
        $this->osvDown();

        $this->travelTo('2026-10-13 07:00:00');
        SecurityAlerts::check(fresh: true);
        $this->travelTo('2026-10-14 07:00:00');
        SecurityAlerts::check(fresh: true, notify: false);

        $last = SecurityAlerts::lastCheck();
        $this->assertFalse($last['complete']);
        $this->assertSame(['OSV couldn\'t be reached: it answered HTTP 503. Npm packages weren\'t checked.'], $last['problems']);
        $this->assertSame('2026-10-12 07:00:00', $last['last_complete_at']?->toDateTimeString());
        $this->assertSame('2026-10-13 07:00:00', $last['incomplete_since']?->toDateTimeString());
        $this->assertSame(1, $last['incomplete_runs'], 'only scheduled (--notify) runs count');
    }

    public function test_one_couldnt_check_notice_after_three_incomplete_runs(): void
    {
        SecurityAlerts::check();
        $this->osvDown();
        Notification::fake();

        SecurityAlerts::check(fresh: true);
        SecurityAlerts::check(fresh: true);
        Notification::assertNothingSent();

        SecurityAlerts::check(fresh: true);
        SecurityAlerts::check(fresh: true);

        Notification::assertSentOnDemandTimes(CheckIncomplete::class, 1);
        Notification::assertSentOnDemand(CheckIncomplete::class, function (CheckIncomplete $notification, array $channels, AnonymousNotifiable $notifiable) {
            $this->assertSame('Halyard: security check incomplete 3 times in a row', $notification->subject());
            $text = html_entity_decode(strip_tags((string) $notification->toMail($notifiable)->render()), ENT_QUOTES);
            $this->assertStringContainsString('OSV couldn\'t be reached', $text);
            $this->assertStringContainsString('The last complete check was on', $text);

            return true;
        });

        // A complete check resets it; three more incomplete ones say so again.
        $this->feed('api.osv.dev/*', fn ($request) => Http::response(self::osvBatch($request)));
        $this->fakeFeeds();
        SecurityAlerts::check(fresh: true);
        $this->osvDown();
        foreach (range(1, 3) as $run) {
            SecurityAlerts::check(fresh: true);
        }
        Notification::assertSentOnDemandTimes(CheckIncomplete::class, 2);
    }

    public function test_the_notice_can_be_turned_off(): void
    {
        config()->set('security-alerts.incomplete.notify_after', 0);
        $this->osvDown();
        Notification::fake();

        foreach (range(1, 4) as $run) {
            SecurityAlerts::check(fresh: true);
        }

        Notification::assertSentOnDemandTimes(CheckIncomplete::class, 0);
    }

    public function test_health_warns_on_an_incomplete_check_and_fails_after_three_days(): void
    {
        $this->travelTo('2026-10-12 07:00:00');
        config()->set('security-alerts.npm.enabled', false);
        $this->lockfile('composer', ['packages' => [['name' => 'symfony/http-foundation', 'version' => 'v7.4.12']]]);
        SecurityAlerts::check(notify: false);
        $this->assertSame(Status::ok()->value, SecurityAlertsCheck::new()->run()->status->value);

        $this->feed('packagist.org/*', Http::response('', 503));
        $this->travelTo('2026-10-13 07:00:00');
        SecurityAlerts::check(fresh: true, notify: false);
        $result = SecurityAlertsCheck::new()->run();
        $this->assertSame(Status::warning()->value, $result->status->value);
        $this->assertStringContainsString('The last vulnerability check was incomplete. Packagist couldn\'t be reached', $result->notificationMessage);

        $this->travelTo('2026-10-15 07:00:00');
        SecurityAlerts::check(fresh: true, notify: false);
        $result = SecurityAlertsCheck::new()->run();
        $this->assertSame(Status::failed()->value, $result->status->value);
        $this->assertStringStartsWith('No complete vulnerability check since 2026-10-12', $result->notificationMessage);
        $this->assertSame(Status::warning()->value, SecurityAlertsCheck::new()->failAfterDaysIncomplete(7)->run()->status->value);
    }

    public function test_the_digest_says_when_the_last_complete_check_was(): void
    {
        $this->travelTo('2026-10-12 07:00:00');
        SecurityAlerts::check(notify: false);
        $this->osvDown();
        $this->travelTo('2026-10-19 07:00:00');
        SecurityAlerts::check(fresh: true, notify: false);
        Notification::fake();

        SecurityAlerts::sendDigest();

        Notification::assertSentOnDemand(WeeklyDigest::class, function (WeeklyDigest $digest, array $channels, AnonymousNotifiable $notifiable) {
            $text = html_entity_decode(strip_tags((string) $digest->toMail($notifiable)->render()), ENT_QUOTES);
            $this->assertStringContainsString('The last complete check was on 12 October 2026; the latest, on 19 October 2026, couldn\'t check everything: OSV couldn\'t be reached', $text);

            return true;
        });
    }
}
