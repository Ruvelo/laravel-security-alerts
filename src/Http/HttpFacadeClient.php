<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Http;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The PSR-18 client the package uses by default: it sends through Laravel's
 * Http facade, so the app's Http::fake(), Http::preventStrayRequests() and
 * global options (a proxy, say) apply to the feeds too.
 */
final class HttpFacadeClient implements ClientInterface
{
    public function __construct(
        private readonly float $timeout = 15.0,
        private readonly float $connectTimeout = 5.0,
    ) {}

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $headers = array_map(fn (array $values): string => implode(', ', $values), $request->getHeaders());
        unset($headers['Host']);

        try {
            return Http::withHeaders($headers)
                ->timeout(max(1, (int) ceil($this->timeout)))
                ->connectTimeout(max(1, (int) ceil(min($this->connectTimeout, $this->timeout))))
                ->withBody((string) $request->getBody(), $request->getHeaderLine('Content-Type') ?: 'application/octet-stream')
                ->send($request->getMethod(), (string) $request->getUri())
                ->toPsrResponse();
        } catch (ConnectionException $e) {
            // A PSR-18 network error, so the core tries again and then falls back.
            throw new NetworkError($request, $e->getMessage(), $e);
        }
    }
}
