<?php

namespace oihana\auth\enums;

use oihana\reflect\traits\ConstantsTrait;

/**
 * The prefixes of the subjects a Casbin rule is written for.
 *
 * A subject reaches Casbin through {@see \oihana\auth\helpers\casbinSafeSubject()},
 * which puts {@see CasbinSubject::NUMERIC_PREFIX} before a subject made of digits only.
 * The subject of a service (machine to machine) is its key after
 * {@see CasbinSubject::SERVICE_PREFIX}: `service:abc123`.
 *
 * @example
 * ```php
 * use oihana\auth\enums\CasbinSubject ;
 * use function oihana\auth\helpers\casbinSafeSubject ;
 *
 * casbinSafeSubject( '364646423545321675' ) ;                     // 'n_364646423545321675'
 * casbinSafeSubject( CasbinSubject::SERVICE_PREFIX . 'abc123' ) ; // 'service:abc123'
 * ```
 *
 * @package oihana\auth\enums
 * @author  Marc Alcaraz
 */
class CasbinSubject
{
    use ConstantsTrait ;

    /**
     * The prefix put before a subject made of digits only, so that PHP never turns it
     * into an integer key inside Casbin.
     */
    public const string NUMERIC_PREFIX = 'n_' ;

    /**
     * The prefix of the subject of a service: the subject is the key of the service after it.
     */
    public const string SERVICE_PREFIX = 'service:' ;
}
