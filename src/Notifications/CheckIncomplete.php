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
        return AlertsNotification::t('incomplete.subject', ['app' => $this->appName(), 'count' => $this->lastCheck['incomplete_runs']]);
    }

    public function since(): string
    {
        $last = $this->lastCheck['last_complete_at'];

        return $last !== null
            ? AlertsNotification::t('incomplete.since', ['date' => $last->translatedFormat('j F Y')])
            : AlertsNotification::t('incomplete.never');
    }

    public function toMail(object $notifiable): MailMessage
    {
        $mail = (new MailMessage)
            ->subject($this->subject())
            ->greeting(AlertsNotification::t('incomplete.greeting'))
            ->line(AlertsNotification::t('incomplete.line', ['app' => $this->appName(), 'count' => $this->lastCheck['incomplete_runs'], 'since' => $this->since()]));

        foreach ($this->lastCheck['problems'] as $problem) {
            $mail->line('- '.AlertsNotification::markdown($problem));
        }

        return $mail->line(AlertsNotification::t('incomplete.run'));
    }

    public function toSlack(object $notifiable): SlackMessage
    {
        $message = (new SlackMessage)
            ->text($this->subject())
            ->headerBlock(AlertsNotification::t('incomplete.header'))
            ->sectionBlock(fn (SectionBlock $block) => $block->text(AlertsNotification::slack(AlertsNotification::t('incomplete.slack', ['count' => $this->lastCheck['incomplete_runs'], 'since' => $this->since()]))));

        foreach (array_slice($this->lastCheck['problems'], 0, 10) as $problem) {
            $message->sectionBlock(fn (SectionBlock $block) => $block->text(AlertsNotification::slack($problem)));
        }

        return $message->contextBlock(fn (ContextBlock $block) => $block->text(AlertsNotification::t('incomplete.slack_run')));
    }

    private function appName(): string
    {
        $name = config('app.name');

        return is_string($name) && $name !== '' ? $name : AlertsNotification::t('your_app');
    }
}
