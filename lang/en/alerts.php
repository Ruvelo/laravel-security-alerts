<?php

declare(strict_types=1);

/*
| The alert, digest and incomplete-check notifications (mail and Slack) and
| the Pulse card. Publish with
| php artisan vendor:publish --tag=security-alerts-lang
| and edit lang/vendor/security-alerts/{locale}/alerts.php.
*/

return [
    'your_app' => 'your app',
    'and' => ':first and :second',
    'unchecked' => ':count package couldn\'t be checked|:count packages couldn\'t be checked',
    'notes' => ':count note|:count notes',
    'caveats' => ':what. Run php artisan security-alerts:check for the details.',
    'footer' => 'Run php artisan security-alerts:check to see every open alert.',

    // A finding, in the mail
    'mail' => [
        'no_fix' => 'no fixed version listed yet',
        'fixed_after' => 'fixed after :version',
        'update_to' => 'update to :version or later',
        'advisory' => 'Advisory',
        'exploited' => 'exploited in the wild',
        'kev_since' => 'In CISA\'s catalogue since :date',
        'kev_overdue' => '; overdue since :date, the date US agencies had to patch by',
        'kev_due' => '; US agencies must patch by :date',
        'also_new' => 'Also new',
        'also' => 'Also',
        'more_notes' => '…and :count more.',
    ],

    // A finding, in Slack
    'slack' => [
        'exploited' => 'Exploited in the wild',
        'fixed_in' => 'Fixed in :version',
        'no_fix' => 'No fixed version listed',
        'kev_since' => 'In CISA KEV since :date',
        'kev_overdue' => ', overdue since :date',
        'kev_due' => ', patch by :date',
        'more' => 'And :count more. Run php artisan security-alerts:check for the full list.',
    ],

    // New vulnerabilities, or known ones now exploited
    'found' => [
        'subject_exploited' => ':app: exploited vulnerability in :package, patch today|:app: :count exploited vulnerabilities, patch today',
        'subject' => ':app: new vulnerability in :package|:app: :count new vulnerabilities in your dependencies',
        'heading_exploited' => 'A vulnerability in :app is being exploited|:count vulnerabilities in :app are being exploited',
        'heading' => 'A new vulnerability in :app|:count new vulnerabilities in :app',
        'intro_exploited' => 'Attackers are using this flaw in the wild, according to CISA\'s catalogue of known exploited vulnerabilities. Update today.|Attackers are using these flaws in the wild, according to CISA\'s catalogue of known exploited vulnerabilities. Update today.',
        'intro' => 'A package :app has installed has a published security advisory.',
        'intro_others' => 'One other new advisory below.|:count other new advisories below.',
        'footer' => 'You\'ll hear about each of these once. Run php artisan security-alerts:check to see every open alert.',
    ],

    // The weekly digest
    'digest' => [
        'subject_none' => ':app: no known vulnerabilities this week',
        'subject' => ':app: :count open vulnerability this week|:app: :count open vulnerabilities this week',
        'heading_none' => 'No known vulnerabilities',
        'heading' => 'One open vulnerability|:count open vulnerabilities',
        'intro_none' => 'The last check found no published advisory for the packages :app has installed. :check',
        'intro' => 'Still installed in :app as of the last check:exploited. :check',
        'exploited' => ', one of them exploited in the wild|, :count of them exploited in the wild',
        'no_check' => 'No check has run yet, or the cache was cleared: these alerts may be out of date.',
        'as_of' => 'As of the last check, on :date.',
        'last_complete' => 'The last complete check was on :date',
        'never_complete' => 'No check has been complete yet',
        'latest_incomplete' => ':last; the latest, on :date, couldn\'t check everything: :problems',
    ],

    // The check couldn't check everything, several times in a row
    'incomplete' => [
        'subject' => ':app: security check incomplete :count times in a row',
        'since' => 'The last complete check was on :date.',
        'never' => 'No check has been complete since this package was installed, or since the cache was cleared.',
        'greeting' => 'Vulnerabilities may be going unnoticed',
        'line' => 'The daily security check of :app\'s packages couldn\'t check everything :count times in a row, so new vulnerabilities may be missed. :since',
        'run' => 'Run php artisan security-alerts:check to see what fails. You\'ll hear about this once, until a check is complete again.',
        'header' => 'Security check incomplete',
        'slack' => 'Couldn\'t check everything :count times in a row. :since',
        'slack_run' => 'Run php artisan security-alerts:check to see what fails.',
    ],

    // The Pulse card
    'pulse' => [
        'title' => 'Security alerts',
        'checked' => 'checked :when',
        'not_checked' => 'not checked yet',
        'package' => 'Package and advisory',
        'fixed_in' => 'Fixed in',
        'severity' => 'Severity',
        'exploited' => 'Exploited',
        'kev_since' => 'In CISA KEV since :date',
    ],
];
