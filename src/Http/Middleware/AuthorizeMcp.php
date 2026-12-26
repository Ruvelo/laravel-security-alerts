<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\Response;

/**
 * The HTTP MCP endpoint, after its own middleware has signed the caller in:
 * when the app defines the `view-security-alerts` gate, only those it
 * allows. Without the gate, whoever the middleware lets through, as before.
 * The Filament plugin follows the same gate.
 */
class AuthorizeMcp
{
    public const GATE = 'view-security-alerts';

    public function handle(Request $request, Closure $next): Response
    {
        if (Gate::has(self::GATE) && ! Gate::forUser($request->user())->allows(self::GATE)) {
            abort(403);
        }

        return $next($request);
    }
}
