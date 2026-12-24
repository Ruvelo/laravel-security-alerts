<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Tests\Feature;

use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Event;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAlerts\Events\VulnerabilityFound;
use Ruvelo\SecurityAlerts\Events\VulnerabilityResolved;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;
use Ruvelo\SecurityAlerts\SecurityAlerts;
use Ruvelo\SecurityAlerts\Tests\TestCase;

class IgnoreTest extends TestCase
{
    use RefreshDatabase;

    protected function tearDown(): void
    {
        CarbonImmutable::setTestNow();

        parent::tearDown();
    }

    public function test_a_configured_ignore_lists_the_finding_as_ignored(): void
    {
        config()->set('security-alerts.ignore', [['id' => 'CVE-2025-54068', 'reason' => 'Only behind the admin SSO', 'until' => '2099-01-31']]);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertCount(12, $report->findings);
        $this->assertNotContains('CVE-2025-54068', array_map(fn (Finding $f) => $f->cve, $report->findings));
        $this->assertCount(1, $report->ignored);
        $this->assertSame('livewire/livewire', $report->ignored[0]->finding->package);
        $this->assertSame('Only behind the admin SSO', $report->ignored[0]->ignore->reason);
        $this->assertSame('2099-01-31', $report->ignored[0]->ignore->until?->format('Y-m-d'));
        $this->assertSame([], $report->exploited());
    }

    public function test_the_command_lists_ignored_findings(): void
    {
        config()->set('security-alerts.ignore', [['id' => 'CVE-2025-54068', 'reason' => 'Only behind the admin SSO', 'until' => '2099-01-31']]);
        $this->fakeFeeds();

        $this->artisan('security-alerts:check')
            ->expectsOutputToContain('Ignored (1)')
            ->expectsOutputToContain('livewire/livewire 3.6.2 CVE-2025-54068 · Only behind the admin SSO · until 2099-01-31')
            ->assertSuccessful();
    }

    public function test_composer_json_audit_ignore_beside_the_lockfile(): void
    {
        $dir = sys_get_temp_dir().'/halyard-'.bin2hex(random_bytes(4));
        mkdir($dir);
        copy(self::FIXTURES.'/composer.lock', $dir.'/composer.lock');
        file_put_contents($dir.'/composer.json', json_encode(['config' => ['audit' => ['ignore' => ['CVE-2025-54068' => 'Patched by hand']]]]));
        config()->set('security-alerts.composer.lockfile', $dir.'/composer.lock');
        $this->beforeApplicationDestroyed(fn () => exec('rm -rf '.escapeshellarg($dir)));
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertCount(1, $report->ignored);
        $this->assertSame('Patched by hand', $report->ignored[0]->ignore->reason);
    }

    public function test_an_ignored_alert_closes_quietly_and_alerts_again_when_the_ignore_ends(): void
    {
        CarbonImmutable::setTestNow('2027-01-10 07:00');
        $this->fakeFeeds();
        SecurityAlerts::check();
        $alert = SecurityAlert::query()->where('cve', 'CVE-2025-54068')->sole();

        config()->set('security-alerts.ignore', [['id' => 'CVE-2025-54068', 'reason' => 'Waiting for 4.0', 'until' => '2027-01-31']]);
        Event::fake([VulnerabilityFound::class, VulnerabilityResolved::class]);
        SecurityAlerts::check(fresh: true);

        $this->assertFalse($alert->refresh()->isOpen());
        Event::assertNotDispatched(VulnerabilityResolved::class);
        Event::assertNotDispatched(VulnerabilityFound::class);

        CarbonImmutable::setTestNow('2027-02-01 07:00');
        $result = SecurityAlerts::check(fresh: true);

        $this->assertTrue($alert->refresh()->isOpen());
        $this->assertNull($alert->notified_at);
        $this->assertCount(1, $result->found);
        $this->assertStringContainsString('was ignored until 2027-01-31 (Waiting for 4.0)', $result->report->notes[0]->message);
        Event::assertDispatched(VulnerabilityFound::class, fn (VulnerabilityFound $e) => $e->alert->is($alert));
    }
}
