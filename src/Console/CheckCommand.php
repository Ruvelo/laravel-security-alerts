<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Console;

use Carbon\CarbonImmutable;
use Illuminate\Console\Command;
use Illuminate\Support\Str;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Exceptions\SecurityAdvisoriesException;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAdvisories\Severity;
use Ruvelo\SecurityAdvisories\Threshold;
use Ruvelo\SecurityAlerts\Exceptions\SecurityAlertsException;
use Ruvelo\SecurityAlerts\SecurityAlerts;
use Symfony\Component\Console\Helper\TableSeparator;
use Throwable;

class CheckCommand extends Command
{
    /** Exit code when a source or lockfile couldn't be read, so the answer is incomplete. */
    public const INCOMPLETE = 2;

    /** Exit code when the check couldn't run: a bad option, the migration missing, an internal error. */
    public const ERROR = 3;

    /** How many unchecked packages or notes the table lists before "and N more". */
    private const LISTED = 10;

    protected $signature = 'security-alerts:check
        {--fail-on= : Exit with 1 when a finding is at least: exploited, critical, high, medium or any}
        {--json : Print the report as JSON}
        {--notify : Remember findings and send alerts for new ones (what the scheduler runs)}
        {--fresh : Ignore cached advisories}';

    protected $description = 'Check installed Composer and npm packages for known vulnerabilities, exploited ones first';

    public function handle(): int
    {
        try {
            $threshold = is_string($this->option('fail-on')) && $this->option('fail-on') !== '' ? Threshold::parse($this->option('fail-on')) : null;

            if ($this->option('notify')) {
                $result = SecurityAlerts::check((bool) $this->option('fresh'));
                $report = $result->report;
            } else {
                $report = SecurityAlerts::scan((bool) $this->option('fresh'));
            }
        } catch (SecurityAlertsException|SecurityAdvisoriesException $e) {
            return $this->couldNotRun($e->getMessage());
        } catch (Throwable $e) {
            report($e);

            return $this->couldNotRun($e->getMessage());
        }

        if ($this->option('json')) {
            $this->line((string) json_encode(SecurityAlerts::toArray($report), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        } else {
            $this->render($report);

            if (isset($result) && $result->notified > 0) {
                $this->components->info('Sent an alert about '.Str::plural('finding', $result->notified, true).'.');
            }
        }

        if ($threshold !== null && $report->failing($threshold) !== []) {
            return self::FAILURE;
        }

        return $report->isComplete() ? self::SUCCESS : self::INCOMPLETE;
    }

    /**
     * The check couldn't run. Never 1, which CI reads as "vulnerable", and
     * with --json still JSON.
     */
    private function couldNotRun(string $message): int
    {
        if ($this->option('json')) {
            $this->line((string) json_encode(['error' => $message], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        } else {
            $this->components->error($message);
        }

        return self::ERROR;
    }

    private function render(Report $report): void
    {
        $this->newLine();

        if ($report->isClean()) {
            if ($report->packageCount() > 0) {
                $this->components->info('No known vulnerabilities in '.$this->scope($report).', checked '.SecurityAlerts::sourceLabel($report, true)
                    .($report->ignored !== [] ? ', apart from '.count($report->ignored).' ignored' : '').'.');
            }
        } else {
            $rows = [];
            foreach ($report->findings as $i => $finding) {
                if ($i > 0) {
                    $rows[] = new TableSeparator;
                }
                $rows[] = $this->row($finding);
            }

            $this->table(['', 'Package', 'Installed', 'Fixed in', 'Advisory'], $rows, 'box');
            $this->newLine();
            foreach ($this->summary($report) as $line) {
                $this->line('  '.$line);
            }
            $this->newLine();
        }

        $this->ignored($report);
        $this->unchecked($report);
        $this->notes($report);

        foreach ($report->problems as $problem) {
            $this->components->warn($problem);
        }
    }

    /**
     * Ignored findings are listed, never hidden: with the reason and the date
     * the ignore ends.
     */
    private function ignored(Report $report): void
    {
        if ($report->ignored === []) {
            return;
        }

        $this->line('  <options=bold>Ignored</> <fg=gray>('.count($report->ignored).')</>');
        foreach ($report->ignored as $ignored) {
            $finding = $ignored->finding;
            $details = array_filter([
                $finding->cve ?? $finding->advisoryId,
                $ignored->ignore->reason,
                $ignored->ignore->until !== null ? 'until '.$ignored->ignore->until->format('Y-m-d') : null,
            ]);
            $this->line('  '.$finding->package.' '.$finding->installed.' <fg=gray>'.implode(' · ', $details).'</>');
        }
        $this->newLine();
    }

    /**
     * Packages no source could vouch for (installed from git or a path, an
     * unreadable version): not findings, but not "clean" either.
     */
    private function unchecked(Report $report): void
    {
        if ($report->unchecked === []) {
            return;
        }

        $this->line('  <options=bold>Not checked</> <fg=gray>('.count($report->unchecked).')</>');
        foreach (array_slice($report->unchecked, 0, self::LISTED) as $item) {
            $this->line('  '.$item->package->name.' '.$item->package->version.' <fg=gray>'.$item->reason.'</>');
        }
        $this->more(count($report->unchecked));
        $this->newLine();
    }

    private function notes(Report $report): void
    {
        if ($report->notes === []) {
            return;
        }

        $this->line('  <options=bold>Notes</> <fg=gray>('.count($report->notes).')</>');
        foreach (array_slice($report->notes, 0, self::LISTED) as $note) {
            $this->line('  '.$note->message);
        }
        $this->more(count($report->notes));
        $this->newLine();
    }

    private function more(int $count): void
    {
        if ($count > self::LISTED) {
            $this->line('  <fg=gray>…and '.($count - self::LISTED).' more: see --json.</>');
        }
    }

    /**
     * @return array<int, string>
     */
    private function row(Finding $finding): array
    {
        $advisory = Str::limit($finding->title, 64, '…');
        $details = array_filter([$finding->cve, $finding->link !== null ? preg_replace('#^https?://(www\.)?#', '', $finding->link) : null]);
        if ($details !== []) {
            $advisory .= "\n<fg=gray>".implode(' · ', $details).'</>';
        }
        if ($finding->isMalicious()) {
            $advisory .= "\n<fg=red;options=bold>Malicious package: remove it</>";
        }
        if ($finding->exploited !== null) {
            $due = $finding->exploited->dueDate;
            $advisory .= "\n<fg=red>In CISA KEV since ".$finding->exploited->dateAdded->format('Y-m-d')
                .match (true) {
                    $due === null => '',
                    $finding->exploited->isOverdue(CarbonImmutable::now()) => ', overdue since '.$due->format('Y-m-d'),
                    default => ', patch by '.$due->format('Y-m-d'),
                }.'</>';
        }

        return [
            match (true) {
                $finding->isMalicious() => '<fg=red;options=bold>Malicious</>',
                $finding->isExploited() => '<fg=red;options=bold>Exploited</>',
                default => $this->severity($finding->severity),
            },
            $finding->package.($finding->ecosystem === Ecosystem::Npm ? ' <fg=gray>npm</>' : '').($finding->isDev ? ' <fg=gray>dev</>' : ''),
            $finding->installed,
            match (true) {
                $finding->isMalicious() => '<fg=red>remove it</>',
                $finding->fixedIn !== null => '<fg=green>'.$finding->fixedIn.'</>',
                default => '<fg=gray>–</>',
            },
            $advisory,
        ];
    }

    private function severity(Severity $severity): string
    {
        return match ($severity) {
            Severity::Critical => '<fg=red>Critical</>',
            Severity::High => '<fg=yellow>High</>',
            Severity::Medium => 'Medium',
            Severity::Low, Severity::NotRated => '<fg=gray>'.$severity->label().'</>',
        };
    }

    /**
     * @return list<string>
     */
    private function summary(Report $report): array
    {
        $parts = [];
        foreach ($report->counts() as $kind => $count) {
            $parts[] = match ($kind) {
                'malicious' => "<fg=red;options=bold>{$count} malicious</>",
                'exploited' => "<fg=red;options=bold>{$count} exploited in the wild</>",
                'not_rated' => $count.' unrated',
                default => $count.' '.$kind,
            };
        }

        $total = count($report->findings);
        $packages = count($report->affectedPackages());
        $line = Str::plural('vulnerability', $total, true).' in '.Str::plural('package', $packages, true).': '.implode(', ', $parts).'.';

        $lines = [$line];

        if (($malicious = $report->malicious()[0] ?? null) !== null) {
            $lines[] = '<options=bold>Malicious package: remove '.$malicious->package.' today.</>';
        }
        $exploited = array_values(array_filter($report->exploited(), fn (Finding $f): bool => ! $f->isMalicious()))[0] ?? null;
        if ($exploited !== null) {
            $lines[] = '<options=bold>Update '.$exploited->package.($exploited->fixedIn !== null && ! str_starts_with($exploited->fixedIn, '>') ? ' to '.$exploited->fixedIn.' or later' : '').' today.</>';
        }

        $lines[] = '<fg=gray>Checked '.$this->scope($report).' '.SecurityAlerts::sourceLabel($report, true).'.</>';

        return $lines;
    }

    private function scope(Report $report): string
    {
        $parts = [];
        foreach (Ecosystem::cases() as $ecosystem) {
            if (($count = $report->packageCount($ecosystem)) > 0) {
                $parts[] = $count.' '.$ecosystem->label();
            }
        }

        return implode(' and ', $parts).' '.Str::plural('package', $report->packageCount());
    }
}
