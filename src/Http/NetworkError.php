<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAlerts\Http;

use Psr\Http\Client\NetworkExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Ruvelo\SecurityAlerts\Exceptions\SecurityAlertsException;
use Throwable;

/**
 * A feed couldn't be reached (DNS, a refused connection, a timeout).
 */
final class NetworkError extends SecurityAlertsException implements NetworkExceptionInterface
{
    public function __construct(private readonly RequestInterface $request, string $message, ?Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }

    public function getRequest(): RequestInterface
    {
        return $this->request;
    }
}
