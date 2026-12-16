<?php namespace Mercator\SecurityHeaders\Classes\Twig;

use Twig\Extension\AbstractExtension;

class NonceExtension extends AbstractExtension
{
    public function getNodeVisitors(): array
    {
        return [new NonceNodeVisitor];
    }
}
