<?php

declare(strict_types=1);

namespace QudsLab\NextSSL;

/** A non-zero return code of a NextSSL call. */
final class NextSSLException extends \RuntimeException
{
    public function __construct(int $code, string $message)
    {
        parent::__construct("nextssl error $code: $message", $code);
    }
}
