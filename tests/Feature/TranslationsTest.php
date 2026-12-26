<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Tests\Feature;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Notifications\AnonymousNotifiable;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;
use Ruvelo\SecurityAlerts\Notifications\VulnerabilitiesFound;
use Ruvelo\SecurityAlerts\Notifications\WeeklyDigest;
use Ruvelo\SecurityAlerts\Tests\TestCase;

class TranslationsTest extends TestCase
{
    use RefreshDatabase;

    public function test_mail_and_slack_follow_the_locale(): void
    {
        $alert = SecurityAlert::factory()->forPackage('acme/pay', '1.0')->create(['fixed_in' => '1.1']);
        app('translator')->addLines([
            'alerts.found.subject' => ':app : nouvelle vulnérabilité dans :package|:app : :count nouvelles vulnérabilités',
            'alerts.mail.update_to' => 'passez à :version ou plus',
            'alerts.slack.fixed_in' => 'Corrigé en :version',
        ], 'fr', 'security-alerts');
        app()->setLocale('fr');

        $notification = new VulnerabilitiesFound(collect([$alert]));

        $this->assertSame('Halyard : nouvelle vulnérabilité dans acme/pay', $notification->subject());
        $this->assertStringContainsString('passez à 1.1 ou plus', (string) $notification->toMail(new AnonymousNotifiable)->render());
        $this->assertStringContainsString('Corrigé en 1.1', json_encode($notification->toSlack(new AnonymousNotifiable)->toArray(), JSON_UNESCAPED_UNICODE) ?: '');
    }

    public function test_english_is_unchanged(): void
    {
        $this->assertSame('Halyard: no known vulnerabilities this week', (new WeeklyDigest(collect()))->subject());
        $alerts = SecurityAlert::factory()->count(2)->create();
        $this->assertSame('Halyard: 2 new vulnerabilities in your dependencies', (new VulnerabilitiesFound($alerts))->subject());
        $this->assertSame('2 packages couldn\'t be checked and 1 note. Run php artisan security-alerts:check for the details.', (new VulnerabilitiesFound($alerts, ['x'], 2))->caveats());
    }
}
