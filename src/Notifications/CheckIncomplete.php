<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Notifications;

use Carbon\CarbonImmutable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Slack\BlockKit\Blocks\ContextBlock;
use Illuminate\Notifications\Slack\BlockKit\Blocks\SectionBlock;
use Illuminate\Notifications\Slack\SlackMessage;

/**
 * Sent once when the scheduled check has been incomplete several times in a
 * row (`incomplete.notify_after`), so a broken source or lockfile doesn't
 * pass for "no news". Sent again only after a complete check.
 */
class CheckIncomplete extends Notification
{
    /**
     * @param  array{checked_at: CarbonImmutable, problems: list<string>, last_complete_at: CarbonImmutable|null, incomplete_runs: int}  $lastCheck  What SecurityAlerts::lastCheck() gives
     */
    public function __construct(public readonly array $lastCheck) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return AlertsNotification::channels($notifiable);
    }

    public function subject(): string
    {
        return $this->appName().': security check incomplete '.$this->lastCheck['incomplete_runs'].' times in a row';
    }

    public function since(): string
    {
        $last = $this->lastCheck['last_complete_at'];

        return $last !== null
            ? 'The last complete check was on '.$last->format('j F Y').'.'
            : 'No check has been complete since this package was installed, or since the cache was cleared.';
    }

    public function toMail(object $notifiable): MailMessage
    {
        $mail = (new MailMessage)
            ->subject($this->subject())
            ->greeting('Vulnerabilities may be going unnoticed')
            ->line('The daily security check of '.$this->appName().'\'s packages couldn\'t check everything '.$this->lastCheck['incomplete_runs'].' times in a row, so new vulnerabilities may be missed. '.$this->since());

        foreach ($this->lastCheck['problems'] as $problem) {
            $mail->line('- '.AlertsNotification::markdown($problem));
        }

        return $mail->line('Run php artisan security-alerts:check to see what fails. You\'ll hear about this once, until a check is complete again.');
    }

    public function toSlack(object $notifiable): SlackMessage
    {
        $message = (new SlackMessage)
            ->text($this->subject())
            ->headerBlock('Security check incomplete')
            ->sectionBlock(fn (SectionBlock $block) => $block->text(AlertsNotification::slack('Couldn\'t check everything '.$this->lastCheck['incomplete_runs'].' times in a row. '.$this->since())));

        foreach (array_slice($this->lastCheck['problems'], 0, 10) as $problem) {
            $message->sectionBlock(fn (SectionBlock $block) => $block->text(AlertsNotification::slack($problem)));
        }

        return $message->contextBlock(fn (ContextBlock $block) => $block->text('Run php artisan security-alerts:check to see what fails.'));
    }

    private function appName(): string
    {
        $name = config('app.name');

        return is_string($name) && $name !== '' ? $name : 'your app';
    }
}
