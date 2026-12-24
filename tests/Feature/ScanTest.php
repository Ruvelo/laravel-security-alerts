<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Tests\Feature;

use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Severity;
use Ruvelo\SecurityAdvisories\Sources\PackagistAdvisorySource;
use Ruvelo\SecurityAlerts\SecurityAlerts;
use Ruvelo\SecurityAlerts\Tests\TestCase;

class ScanTest extends TestCase
{
    public function test_it_finds_the_halyard_vulnerabilities_exploited_first(): void
    {
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertTrue($report->isComplete());
        $this->assertSame(['composer' => 67, 'npm' => 38], $report->packages);
        $this->assertSame([Ecosystem::Composer, Ecosystem::Npm], $report->checked);
        $this->assertCount(13, $report->findings);
        $this->assertSame(['exploited' => 1, 'critical' => 2, 'high' => 4, 'medium' => 5, 'low' => 1], $report->counts());

        $first = $report->findings[0];
        $this->assertSame('livewire/livewire', $first->package);
        $this->assertSame('3.6.2', $first->installed);
        $this->assertSame('3.6.4', $first->fixedIn);
        $this->assertSame('CVE-2025-54068', $first->cve);
        $this->assertSame(Severity::Critical, $first->severity);
        $this->assertTrue($first->isExploited());
        $this->assertSame('2026-03-20', $first->exploited?->dateAdded->format('Y-m-d'));
        $this->assertSame('2026-04-03', $first->exploited?->dueDate?->format('Y-m-d'));
        $this->assertSame('https://github.com/advisories/GHSA-29cq-5w36-x7w3', $first->link);

        $this->assertSame(
            ['livewire/livewire', 'form-data', 'predis/predis', 'form-data', 'guzzlehttp/guzzle', 'maatwebsite/excel', 'vite', 'guzzlehttp/guzzle', 'laravel/framework', 'livewire/livewire', 'symfony/http-foundation', 'vite', 'laravel/framework'],
            array_map(fn (Finding $f) => $f->package, $report->findings),
        );

        $formData = $report->findings[1];
        $this->assertSame(Ecosystem::Npm, $formData->ecosystem);
        $this->assertSame('4.0.4', $formData->fixedIn);
        $this->assertTrue($formData->isDev);
        $this->assertFalse($formData->isExploited());
    }

    public function test_only_package_names_and_versions_are_sent(): void
    {
        $this->fakeFeeds();

        SecurityAlerts::scan();

        Http::assertSent(function (Request $request): bool {
            if (! str_contains($request->url(), 'packagist.org')) {
                return false;
            }
            $this->assertSame('POST', $request->method());
            $this->assertSame(['packages'], array_keys($request->data()));
            $this->assertContains('livewire/livewire', $request['packages']);
            $this->assertNotContains('phpunit/phpunit', $request['packages'], 'Dev packages are left out by default');
            $this->assertStringStartsWith('ruvelo/laravel-security-alerts', $request->header('User-Agent')[0]);

            return true;
        });

        Http::assertSent(function (Request $request): bool {
            if (! str_ends_with($request->url(), '/querybatch')) {
                return false;
            }
            foreach ($request['queries'] as $query) {
                $this->assertSame(['package', 'version'], array_keys($query));
                $this->assertSame(['name', 'ecosystem'], array_keys($query['package']));
            }

            return true;
        });

        Http::assertSent(fn (Request $request) => $request->method() === 'GET' && str_contains($request->url(), 'cisa.gov'));
        Http::assertSentCount(1 + 1 + 4 + 1);
    }

    public function test_composer_dev_packages_when_configured(): void
    {
        config()->set('security-alerts.composer.include_dev', true);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $phpunit = array_values(array_filter($report->findings, fn (Finding $f) => $f->package === 'phpunit/phpunit'));
        $this->assertCount(1, $phpunit);
        $this->assertTrue($phpunit[0]->isDev);
        $this->assertSame('11.5.50', $phpunit[0]->fixedIn);
    }

    public function test_dev_packages_are_left_out_by_default_as_before(): void
    {
        $this->project(devInstalled: true);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(67, $report->packageCount(Ecosystem::Composer));
        $this->assertNotContains('phpunit/phpunit', array_map(fn (Finding $f) => $f->package, $report->findings));
    }

    public function test_with_null_installed_dev_packages_are_checked(): void
    {
        $this->project(devInstalled: true);
        config()->set('security-alerts.composer.include_dev', null);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(['composer' => 67 + $this->devCount(), 'npm' => 38], $report->packages);
        $this->assertContains('phpunit/phpunit', array_map(fn (Finding $f) => $f->package, $report->findings));
    }

    public function test_dev_packages_that_are_not_installed_are_left_out(): void
    {
        $this->project(devInstalled: false);
        config()->set('security-alerts.composer.include_dev', null);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(67, $report->packageCount(Ecosystem::Composer));
        $this->assertNotContains('phpunit/phpunit', array_map(fn (Finding $f) => $f->package, $report->findings));
    }

    public function test_include_dev_set_to_false_still_wins(): void
    {
        $this->project(devInstalled: true);
        config()->set('security-alerts.composer.include_dev', false);
        $this->fakeFeeds();

        $this->assertSame(67, SecurityAlerts::scan()->packageCount(Ecosystem::Composer));
    }

    public function test_the_apps_http_fakes_reach_the_feeds_without_a_binding(): void
    {
        $this->assertFalse($this->app->bound(ClientInterface::class));
        $this->fakeFeeds();

        $this->assertTrue(SecurityAlerts::scan()->isComplete());
        Http::assertSent(fn (Request $request) => str_contains($request->url(), 'packagist.org'));
    }

    public function test_a_bound_psr18_client_is_used_instead(): void
    {
        $client = new class implements ClientInterface
        {
            /** @var list<string> */
            public array $urls = [];

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                $this->urls[] = (string) $request->getUri();

                return new Response(503);
            }
        };
        $this->app->instance(ClientInterface::class, $client);
        $this->fakeFeeds();

        $this->assertFalse(SecurityAlerts::scan()->isComplete());
        $this->assertContains(PackagistAdvisorySource::URL, $client->urls);
        Http::assertNothingSent();
    }

    public function test_npm_can_be_left_out(): void
    {
        config()->set('security-alerts.npm.enabled', false);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(['composer' => 67], $report->packages);
        $this->assertCount(9, $report->findings);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'osv.dev'));
    }

    public function test_npm_production_only(): void
    {
        config()->set('security-alerts.npm.include_dev', false);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(3, $report->packageCount(Ecosystem::Npm));
        $this->assertSame([], array_filter($report->findings, fn (Finding $f) => $f->ecosystem === Ecosystem::Npm));
    }

    public function test_a_yarn_lock_without_a_package_lock_is_a_note(): void
    {
        $dir = sys_get_temp_dir().'/halyard-'.bin2hex(random_bytes(4));
        mkdir($dir);
        touch($dir.'/yarn.lock');
        $this->beforeApplicationDestroyed(fn () => exec('rm -rf '.escapeshellarg($dir)));
        $this->app->setBasePath($dir);
        config()->set('security-alerts.npm.lockfile', null);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertTrue($report->isComplete(), 'a note, not a problem');
        $this->assertStringContainsString('yarn.lock', $report->notes[0]->message);
        $this->assertSame(0, $report->packageCount(Ecosystem::Npm));
    }

    public function test_npm_shrinkwrap_is_preferred_as_npm_does(): void
    {
        $dir = sys_get_temp_dir().'/halyard-'.bin2hex(random_bytes(4));
        mkdir($dir);
        copy(self::FIXTURES.'/package-lock.json', $dir.'/npm-shrinkwrap.json');
        file_put_contents($dir.'/package-lock.json', '{"lockfileVersion": 3, "packages": {}}');
        $this->beforeApplicationDestroyed(fn () => exec('rm -rf '.escapeshellarg($dir)));
        $this->app->setBasePath($dir);
        config()->set('security-alerts.npm.lockfile', null);
        $this->fakeFeeds();

        $this->assertSame(38, SecurityAlerts::scan()->packageCount(Ecosystem::Npm));
    }

    public function test_a_bun_lock_can_be_configured(): void
    {
        $path = sys_get_temp_dir().'/halyard-'.bin2hex(random_bytes(4)).'/bun.lock';
        mkdir(dirname($path));
        file_put_contents($path, <<<'LOCK'
            {
              "lockfileVersion": 1,
              "workspaces": { "": { "name": "halyard", "dependencies": { "axios": "^1.7.0", }, }, },
              "packages": {
                "axios": ["axios@1.20.0", "", { "dependencies": { "form-data": "^4.0.0", }, }, "sha512-x"],
                "form-data": ["form-data@4.0.3", "", {}, "sha512-y"],
              },
            }
            LOCK);
        $this->beforeApplicationDestroyed(fn () => exec('rm -rf '.escapeshellarg(dirname($path))));
        config()->set('security-alerts.npm.lockfile', $path);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertSame(2, $report->packageCount(Ecosystem::Npm));
        $this->assertContains('form-data', array_map(fn (Finding $f) => $f->package, $report->findings));
    }

    public function test_no_package_lock_is_normal(): void
    {
        config()->set('security-alerts.npm.lockfile', '/nowhere/package-lock.json');
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertTrue($report->isComplete());
        $this->assertSame([Ecosystem::Composer], $report->checked);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'osv.dev'));
    }

    public function test_no_composer_lock_is_reported(): void
    {
        config()->set('security-alerts.composer.lockfile', '/nowhere/composer.lock');
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertFalse($report->isComplete());
        $this->assertSame(['Couldn\'t find composer.lock at /nowhere/composer.lock, so Composer packages weren\'t checked.'], $report->problems);
        $this->assertSame([Ecosystem::Npm], $report->checked);
        $this->assertCount(4, $report->findings);
    }

    public function test_a_broken_lockfile_is_reported(): void
    {
        $this->lockfile('composer', ['nope' => true]);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertStringContainsString('it has no "packages" list. Composer packages weren\'t checked.', $report->problems[0]);
    }

    public function test_packagist_down(): void
    {
        $this->fakeFeeds(['packagist.org/*' => Http::response('Bad gateway', 502)]);

        $report = SecurityAlerts::scan();

        $this->assertFalse($report->isComplete());
        $this->assertSame(['Packagist couldn\'t be reached: it answered HTTP 502. Composer packages weren\'t checked.'], $report->problems);
        $this->assertSame([Ecosystem::Npm], $report->checked);
        $this->assertSame(['composer' => 67, 'npm' => 38], $report->packages);
    }

    public function test_packagist_unreachable(): void
    {
        $this->fakeFeeds(['packagist.org/*' => Http::failedConnection()]);

        $report = SecurityAlerts::scan();

        $this->assertStringStartsWith('Packagist couldn\'t be reached', $report->problems[0]);
    }

    public function test_a_failed_request_is_tried_again(): void
    {
        $this->fakeFeeds(['packagist.org/*' => Http::sequence()->push('Busy', 503)->push(self::fixture('packagist.json'))]);

        $report = SecurityAlerts::scan();

        $this->assertTrue($report->isComplete());
        $this->assertCount(13, $report->findings);
    }

    public function test_osv_down(): void
    {
        $this->fakeFeeds(['api.osv.dev/v1/vulns/*' => Http::response([], 500)]);

        $report = SecurityAlerts::scan();

        $this->assertSame(['OSV couldn\'t be reached: it answered HTTP 500. Npm packages weren\'t checked.'], $report->problems);
        $this->assertSame([Ecosystem::Composer], $report->checked);
    }

    public function test_kev_down_still_reports_but_says_so(): void
    {
        $this->fakeFeeds(['www.cisa.gov/*' => Http::response('<html>Access denied</html>', 403)]);

        $report = SecurityAlerts::scan();

        $this->assertCount(13, $report->findings);
        $this->assertSame([], $report->exploited());
        $this->assertFalse($report->kevChecked);
        $this->assertSame(['CISA KEV couldn\'t be reached: it answered HTTP 403. Findings aren\'t marked as exploited this time.'], $report->problems);
    }

    public function test_kev_can_be_turned_off(): void
    {
        config()->set('security-alerts.sources.kev.enabled', false);
        $this->fakeFeeds();

        $report = SecurityAlerts::scan();

        $this->assertTrue($report->isComplete());
        $this->assertSame([], $report->exploited());
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'cisa.gov'));
    }

    public function test_feeds_are_cached_and_fresh_skips_the_cache(): void
    {
        $this->fakeFeeds();

        SecurityAlerts::scan();
        Http::assertSentCount(7);

        $again = SecurityAlerts::scan();
        Http::assertSentCount(7);
        $this->assertCount(13, $again->findings);

        SecurityAlerts::scan(fresh: true);
        Http::assertSentCount(14);
    }

    public function test_a_changed_osv_advisory_is_fetched_again(): void
    {
        $modified = null;
        $this->fakeFeeds(['api.osv.dev/v1/querybatch' => function (Request $request) use (&$modified) {
            $batch = self::osvBatch($request);
            if ($modified !== null) {
                $batch['results'][1]['vulns'][0]['modified'] = $modified;
            }

            return Http::response($batch);
        }]);
        config()->set('security-alerts.cache.advisories_ttl', 0);

        SecurityAlerts::scan();
        Http::assertSentCount(7);

        $modified = '2026-10-11T00:00:00Z';
        SecurityAlerts::scan();

        Http::assertSentCount(7 + 3);
        $this->assertCount(2, Http::recorded(fn (Request $request) => str_ends_with($request->url(), '/vulns/GHSA-fjxv-7rqg-78g4')));
        $this->assertCount(1, Http::recorded(fn (Request $request) => str_ends_with($request->url(), '/vulns/GHSA-hmw2-7cc7-3qxx')));
    }

    public function test_many_packages_are_batched(): void
    {
        $packages = array_map(fn (int $i) => ['name' => "acme/package-{$i}", 'version' => '1.0.0'], range(1, PackagistAdvisorySource::BATCH + 50));
        $this->lockfile('composer', ['packages' => $packages]);
        config()->set('security-alerts.npm.enabled', false);
        Http::fake([
            'packagist.org/*' => Http::response(['advisories' => ['acme/package-7' => [[
                'advisoryId' => 'PKSA-7', 'packageName' => 'acme/package-7', 'title' => 'Seven', 'affectedVersions' => '<1.0.1', 'cve' => null, 'severity' => 'low',
            ]]]]),
            'www.cisa.gov/*' => Http::response(self::fixture('kev.json')),
        ]);

        $report = SecurityAlerts::scan();

        Http::assertSentCount(2);
        $this->assertCount(1, $report->findings, 'The same advisory answered twice is one finding');
        $this->assertSame('1.0.1', $report->findings[0]->fixedIn);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'cisa.gov'));
    }

    public function test_a_mirror_can_be_configured(): void
    {
        config()->set('security-alerts.sources.packagist.url', 'https://repo.example.com/api/security-advisories/');
        $this->fakeFeeds(['repo.example.com/*' => Http::response(['advisories' => []])]);

        $report = SecurityAlerts::scan();

        Http::assertSent(fn (Request $request) => str_starts_with($request->url(), 'https://repo.example.com/'));
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'packagist.org'));
        $this->assertCount(4, $report->findings);
    }

    /**
     * Copies the Halyard composer.lock to a project of its own, with a
     * vendor/composer/installed.json saying whether dev packages are installed.
     */
    private function project(bool $devInstalled): void
    {
        $dir = sys_get_temp_dir().'/halyard-'.bin2hex(random_bytes(4));
        mkdir($dir.'/vendor/composer', 0777, true);
        $lock = self::fixture('composer.lock');
        file_put_contents($dir.'/composer.lock', json_encode($lock));
        $dev = array_map(fn (array $p): array => $p + ['dev' => true], $lock['packages-dev']);
        file_put_contents($dir.'/vendor/composer/installed.json', json_encode([
            'packages' => [...$lock['packages'], ...($devInstalled ? $dev : [])],
            'dev' => $devInstalled,
            'dev-package-names' => $devInstalled ? array_column($dev, 'name') : [],
        ]));
        config()->set('security-alerts.composer.lockfile', $dir.'/composer.lock');
        $this->beforeApplicationDestroyed(fn () => exec('rm -rf '.escapeshellarg($dir)));
    }

    private function devCount(): int
    {
        return count(self::fixture('composer.lock')['packages-dev']);
    }
}
