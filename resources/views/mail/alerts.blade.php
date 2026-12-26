@php
    $fix = fn ($alert) => $alert->fixed_in === null
        ? __('security-alerts::alerts.mail.no_fix')
        : (str_starts_with($alert->fixed_in, '>') ? __('security-alerts::alerts.mail.fixed_after', ['version' => $md(substr($alert->fixed_in, 1))]) : __('security-alerts::alerts.mail.update_to', ['version' => $md($alert->fixed_in)]));
    $advisory = fn ($alert) => $md($alert->title).($alert->cve ? ' · '.$alert->cve : '');
    // Written raw, so only http(s) URLs, with anything that could end the Markdown link encoded.
    $link = fn ($alert) => is_string($alert->link) && preg_match('#^https?://#i', $alert->link) === 1
        ? ' · ['.__('security-alerts::alerts.mail.advisory').']('.str_replace([' ', '(', ')', '<', '>', '"', "'", '\\'], ['%20', '%28', '%29', '%3C', '%3E', '%22', '%27', '%5C'], $alert->link).')'
        : '';
@endphp
<x-mail::message>
# {{ $heading }}

{{ $intro }}

@foreach ($exploited as $alert)
<x-mail::panel>
**{{ $md($alert->package) }} {{ $md($alert->version) }}** · {{ $alert->severity->label() }} · {{ __('security-alerts::alerts.mail.exploited') }}<br>
{{ $advisory($alert) }}{!! $link($alert) !!}<br>
{!! __('security-alerts::alerts.mail.kev_since', ['date' => e($alert->exploited_at?->translatedFormat('j F Y'))]) !!}{{ $alert->kev_due_date ? __('security-alerts::alerts.mail.'.($overdue($alert) ? 'kev_overdue' : 'kev_due'), ['date' => $alert->kev_due_date->translatedFormat('j F Y')]) : '' }}. **{{ ucfirst($fix($alert)) }}.**
</x-mail::panel>

@endforeach
@if ($others->isNotEmpty())
@if ($exploited->isNotEmpty())
## {{ __('security-alerts::alerts.mail.'.($others->count() === 1 ? 'also_new' : 'also')) }}

@endif
@foreach ($others as $alert)
- **{{ $md($alert->package) }} {{ $md($alert->version) }}** · {{ $alert->severity->label() }} · {{ $fix($alert) }}<br>{{ $advisory($alert) }}{!! $link($alert) !!}
@endforeach

@endif
@if ($caveats !== null)
**{{ $caveats }}**

@foreach ($notes as $note)
- {{ $md($note) }}
@endforeach
@if ($moreNotes > 0)
- {{ __('security-alerts::alerts.mail.more_notes', ['count' => $moreNotes]) }}
@endif

@endif
{{ $footer }}
</x-mail::message>
