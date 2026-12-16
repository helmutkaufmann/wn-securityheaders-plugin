<?php namespace Mercator\SecurityHeaders\Classes\Twig;

use Twig\Environment;
use Twig\Node\ModuleNode;
use Twig\Node\Node;
use Twig\Node\TextNode;
use Twig\NodeVisitor\NodeVisitorInterface;

/**
 * Finds <script> tags in the literal text of a template, at compile time.
 * Output of {{ variables }} is never a TextNode, so injected data gets no nonce.
 */
class NonceNodeVisitor implements NodeVisitorInterface
{
    protected bool $inScript = false;

    public function enterNode(Node $node, Environment $env): Node
    {
        if ($node instanceof ModuleNode) {
            $this->inScript = false;
        }
        return $node;
    }

    public function leaveNode(Node $node, Environment $env): ?Node
    {
        if (get_class($node) !== TextNode::class) {
            return $node;
        }
        $data = $node->getAttribute('data');
        $offsets = self::offsets($data, $this->inScript);
        return $offsets ? new NonceTextNode($data, $offsets, $node->getTemplateLine()) : $node;
    }

    /**
     * Positions right after "<script" where a nonce belongs. Skips text inside a script body
     * (a "<script>" in a JS string) and tags that already carry a nonce.
     */
    public static function offsets(string $data, bool &$inScript): array
    {
        $offsets = [];
        preg_match_all('~<script(?=[\s>])|</script\s*>~i', $data, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[0] as [$match, $pos]) {
            if ($match[1] === '/') {
                $inScript = false;
            } elseif (!$inScript) {
                $inScript = true;
                $after = $pos + 7;
                $tag = substr($data, $after, strcspn($data, '>', $after));
                if (!preg_match('~(?:^|\s)nonce\s*=~i', $tag)) {
                    $offsets[] = $after;
                }
            }
        }
        return $offsets;
    }

    public function getPriority(): int
    {
        return 0;
    }
}
