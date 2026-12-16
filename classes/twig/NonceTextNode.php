<?php namespace Mercator\SecurityHeaders\Classes\Twig;

use Mercator\SecurityHeaders\Classes\Context;
use Twig\Compiler;
use Twig\Node\TextNode;

class NonceTextNode extends TextNode
{
    public function __construct(string $data, protected array $offsets, int $lineno)
    {
        parent::__construct($data, $lineno);
    }

    public function compile(Compiler $compiler): void
    {
        $data = $this->getAttribute('data');
        $class = '\\' . Context::class;
        $compiler->addDebugInfo($this)->write('yield ');
        $from = 0;
        foreach ($this->offsets as $offset) {
            $compiler
                ->string(substr($data, $from, $offset - $from))
                // Guarded: a compiled template must keep working if the plugin is removed
                ->raw(" . (class_exists('$class') ? $class::autoAttribute() : '') . ");
            $from = $offset;
        }
        $compiler->string(substr($data, $from))->raw(";\n");
    }
}
