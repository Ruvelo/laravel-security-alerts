<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Tests\Feature;

use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Schema;
use RuntimeException;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAlerts\Console\CheckCommand;
use Ruvelo\SecurityAlerts\Models\SecurityAlert;
use Ruvelo\SecurityAlerts\Notifications\VulnerabilitiesFound;
use Ruvelo\SecurityAlerts\Scanner;
use Ruvelo\SecurityAlerts\Tests\TestCase;

class CheckCommandTest extends TestCase
{
    use RefreshDatabase;

    protected function tearDown(): void
    {
        CarbonImmutable::setTestNow();

        parent::tearDown();
    }

    public function test_a_table_exploited_first_and_a_summary(): void
    {
        CarbonImmutable::setTestNow('2026-03-25 07:00');
        $this->fakeFeeds();

        $code = Artisan::call('security-alerts:check');
        $output = Artisan::output();

        $this->assertSame(0, $code);
        $this->assertMatchesRegularExpression('/Exploited\s+│ livewire\/livewire\s+│ 3\.6\.2\s+│ 3\.6\.4/u', $output);
        $this->assertStringContainsString('In CISA KEV since 2026-03-20, patch by 2026-04-03', $output);
        $this->assertStringContainsString('form-data npm dev', $output);
        $this->assertStringContainsString('13 vulnerabilities in 8 packages: 1 exploited in the wild, 2 critical, 4 high, 5 medium, 1 low.', $output);
        $this->assertStringContainsString('Update livewire/livewire to 3.6.4 or later today.', $output);
        $this->assertStringContainsString('Checked 67 Composer and 38 npm packages via public feeds.', $output);
        $this->assertLessThan(strpos($output, 'predis/predis'), strpos($output, 'livewire/livewire'));
        $this->assertStringNotContainsStringIgnoringCase('valtry', $output);
    }

    public function test_a_kev_due_date_in_the_past_is_overdue(): void
    {
        CarbonImmutable::setTestNow('2026-04-10 07:00');
        $this->fakeFeeds();

        $this->artisan('security-alerts:check')
            ->expectsOutputToContain('In CISA KEV since 2026-03-20, overdue since 2026-04-03')
            ->doesntExpectOutputToContain('patch by');
    }

    public function test_packages_not_checked_and_notes_are_listed_under_the_table(): void
    {
        $this->fakeFeeds();
        $this->lockfile('npm', ['lockfileVersion' => 3, 'packages' => [
            '' => ['name' => 'halyard'],
            'node_modules/form-data' => ['version' => '4.0.3', 'resolved' => 'https://registry.npmjs.org/form-data/-/form-data-4.0.3.tgz'],
            'node_modules/ui-kit' => ['version' => '1.0.0', 'resolved' => 'git+ssh://git@github.com/halyard/ui-kit.git#0f1e2d3'],
        ]]);
        config()->set('security-alerts.ignore', [['id' => 'CVE-2025-54068', 'reason' => 'Waiting for 4.0', 'until' => '2026-01-31']]);

        Artisan::call('security-alerts:check');
        $output = Artisan::output();

        $this->assertStringContainsString('Not checked (1)', $output);
        $this->assertMatchesRegularExpression('/ui-kit git\+ssh:\/\/github\.com\/halyard\/ui-kit\.git#0f1e2d3 .+/', $output);
        $this->assertStringContainsString('Notes (1)', $output);
        $this->assertStringContainsString('was ignored until 2026-01-31 (Waiting for 4.0): it is reported again.', $output);
        $this->assertLessThan(strpos($output, 'Not checked'), strpos($output, 'Checked 67 Composer'));
    }

    public function test_a_malicious_package_says_remove_it(): void
    {
        $this->fakeFeeds([
            'api.osv.dev/v1/querybatch' => Http::response(['results' => [['vulns' => [['id' => 'MAL-2026-1234', 'modified' => '2026-12-01T00:00:00Z']]]]]),
            'api.osv.dev/v1/vulns/*' => Http::response([
                'id' => 'MAL-2026-1234',
                'summary' => 'Malicious code in left-padder (npm)',
                'modified' => '2026-12-01T00:00:00Z',
                'affected' => [['package' => ['ecosystem' => 'npm', 'name' => 'left-padder'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '0']]]]]],
            ]),
        ]);
        $this->lockfile('npm', ['lockfileVersion' => 3, 'packages' => ['' => ['name' => 'halyard'], 'node_modules/left-padder' => ['version' => '1.0.2']]]);

        Artisan::call('security-alerts:check');
        $output = Artisan::output();

        $this->assertMatchesRegularExpression('/Malicious\s+│ left-padder npm\s+│ 1\.0\.2\s+│ remove it/u', $output);
        $this->assertStringContainsString('Malicious package: remove left-padder today.', $output);
        $this->assertStringContainsString('1 malicious', $output);
    }

    public function test_it_changes_nothing_without_notify(): void
    {
        $this->fakeFeeds();
        config()->set('security-alerts.notify.mail', ['maya@halyard.test']);
        Notification::fake();

        $this->artisan('security-alerts:check')->assertSuccessful();

        $this->assertSame(0, SecurityAlert::query()->count());
        Notification::assertNothingSent();
    }

    public function test_notify_remembers_and_sends(): void
    {
        $this->fakeFeeds();
        config()->set('security-alerts.notify.mail', ['maya@halyard.test']);
        Notification::fake();

        $this->artisan('security-alerts:check --notify')
            ->expectsOutputToContain('Sent an alert about 13 findings.')
            ->assertSuccessful();

        $this->assertSame(13, SecurityAlert::query()->count());
        Notification::assertSentOnDemandTimes(VulnerabilitiesFound::class, 1);

        $this->artisan('security-alerts:check --notify')->doesntExpectOutputToContain('Sent an alert')->assertSuccessful();
    }

    public function test_notify_without_the_migration(): void
    {
        $this->fakeFeeds();
        Schema::drop('security_alerts');

        $this->artisan('security-alerts:check --notify')
            ->expectsOutputToContain('Run: php artisan migrate')
            ->assertExitCode(CheckCommand::ERROR);
    }

    public function test_fail_on_thresholds_for_ci(): void
    {
        $this->fakeFeeds();

        $this->artisan('security-alerts:check --fail-on=exploited')->assertExitCode(1);
        $this->artisan('security-alerts:check --fail-on=high')->assertExitCode(1);
        $this->artisan('security-alerts:check --fail-on=any')->assertExitCode(1);
    }

    public function test_fail_on_passes_when_nothing_reaches_it(): void
    {
        $this->fakeFeeds();
        config()->set('security-alerts.npm.enabled', false);
        $this->lockfile('composer', ['packages' => [['name' => 'symfony/http-foundation', 'version' => 'v7.4.12']]]);

        $this->artisan('security-alerts:check --fail-on=exploited')->assertExitCode(0);
        $this->artisan('security-alerts:check --fail-on=high')->assertExitCode(0);
        $this->artisan('security-alerts:check --fail-on=medium')->assertExitCode(1);
    }

    public function test_an_unknown_threshold(): void
    {
        $this->fakeFeeds();

        $this->artisan('security-alerts:check --fail-on=severe')
            ->expectsOutputToContain('"severe" isn\'t a threshold')
            ->assertExitCode(CheckCommand::ERROR);
        Http::assertNothingSent();
    }

    public function test_errors_exit_with_3_and_never_look_like_findings(): void
    {
        $this->assertSame(3, CheckCommand::ERROR);

        $this->assertSame(CheckCommand::ERROR, Artisan::call('security-alerts:check --json --fail-on=severe'));
        $json = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame(['error'], array_keys($json));
        $this->assertStringContainsString('"severe" isn\'t a threshold', $json['error']);

        Schema::drop('security_alerts');
        $this->fakeFeeds();
        $this->assertSame(CheckCommand::ERROR, Artisan::call('security-alerts:check --json --notify'));
        $this->assertStringContainsString('php artisan migrate', json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR)['error']);
    }

    public function test_an_internal_error_exits_with_3(): void
    {
        $this->app->instance(Scanner::class, new class extends Scanner
        {
            public function scan(bool $fresh = false): Report
            {
                throw new RuntimeException('Disk on fire');
            }
        });

        $this->assertSame(CheckCommand::ERROR, Artisan::call('security-alerts:check'));
        $this->assertStringContainsString('Disk on fire', Artisan::output());

        $this->assertSame(CheckCommand::ERROR, Artisan::call('security-alerts:check --json'));
        $this->assertSame(['error' => 'Disk on fire'], json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR));
    }

    public function test_json(): void
    {
        $this->fakeFeeds();

        Artisan::call('security-alerts:check --json');
        $json = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);

        $this->assertTrue($json['complete']);
        $this->assertSame(['composer' => 67, 'npm' => 38], $json['packages']);
        $this->assertSame(['exploited' => 1, 'critical' => 2, 'high' => 4, 'medium' => 5, 'low' => 1], $json['counts']);
        $this->assertCount(13, $json['findings']);
        $this->assertSame('livewire/livewire', $json['findings'][0]['package']);
        $this->assertTrue($json['findings'][0]['exploited']);
        $this->assertSame('2026-04-03', $json['findings'][0]['kev']['due_date']);
    }

    public function test_json_with_fail_on(): void
    {
        $this->fakeFeeds();

        $this->assertSame(1, Artisan::call('security-alerts:check --json --fail-on=exploited'));
        $this->assertJson(Artisan::output());
    }

    public function test_all_clear(): void
    {
        $this->fakeFeeds();
        config()->set('security-alerts.npm.enabled', false);
        $this->lockfile('composer', ['packages' => [['name' => 'laravel/framework', 'version' => 'v13.35.0'], ['name' => 'nesbot/carbon', 'version' => '3.14.2']]]);

        $this->artisan('security-alerts:check --fail-on=any')
            ->expectsOutputToContain('No known vulnerabilities in 2 Composer packages, checked via public feeds.')
            ->assertExitCode(0);
    }

    public function test_an_incomplete_check_exits_with_2(): void
    {
        $this->fakeFeeds(['api.osv.dev/*' => Http::response('', 503)]);

        $this->artisan('security-alerts:check')
            ->expectsOutputToContain('OSV couldn\'t be reached')
            ->assertExitCode(CheckCommand::INCOMPLETE);
    }

    public function test_a_failing_threshold_wins_over_incomplete(): void
    {
        $this->fakeFeeds(['api.osv.dev/*' => Http::response('', 503)]);

        $this->artisan('security-alerts:check --fail-on=exploited')->assertExitCode(1);
    }

    public function test_fresh_skips_the_cache(): void
    {
        $this->fakeFeeds();

        Artisan::call('security-alerts:check');
        Artisan::call('security-alerts:check');
        Http::assertSentCount(7);

        Artisan::call('security-alerts:check --fresh');
        Http::assertSentCount(14);
    }
}
