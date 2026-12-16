<?php
$t = fn ($k, $r = []) => trans('mercator.securityheaders::lang.violations.' . $k, $r);
$what = function ($row) use ($t) {
    $key = 'what_' . str_replace('-', '_', $row->directive);
    $text = $t($key);
    return $text === 'mercator.securityheaders::lang.violations.' . $key ? $t('what_other') : $text;
};
$hint = fn ($row) => $t(['eval' => 'hint_eval', 'inline' => 'hint_inline'][$row->blocked] ?? 'hint_other');
?>
<div class="sh-violations">
    <div class="sh-intro"><i class="icon-info-circle"></i><span><?= e($t('intro')) ?></span></div>
    <?php if ($rows->isEmpty()): ?>
        <div class="sh-card sh-empty"><i class="icon-check-circle"></i><?= e($t('empty')) ?></div>
    <?php else: ?>
        <div class="sh-card">
            <table>
                <thead><tr>
                    <th><?= e($t('blocked')) ?></th>
                    <th><?= e($t('page')) ?></th>
                    <th class="sh-num"><?= e($t('hits')) ?></th>
                    <th><?= e($t('last')) ?></th>
                    <th></th>
                </tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <td>
                            <div class="sh-source"><?= e(preg_replace('~^https://~', '', $row->blocked)) ?></div>
                            <div class="sh-what"><span class="sh-directive"><?= e($row->directive) ?></span><?= e($what($row)) ?></div>
                        </td>
                        <td><?= e($row->page) ?></td>
                        <td class="sh-num"><?= (int) $row->hits ?></td>
                        <td class="sh-nowrap"><?= e($row->updated_at->format('d.m.Y H:i')) ?></td>
                        <td class="sh-action">
                        <?php if ($this->allowable($row)): ?>
                            <button type="button" class="btn btn-sm btn-primary"
                                data-request="onAllow" data-request-data="id: <?= (int) $row->id ?>"
                                data-request-confirm="<?= e($t($row->directive === 'script-src' ? 'confirm_script' : 'confirm', ['source' => $row->blocked, 'directive' => $row->directive])) ?>"
                            ><?= e($t('allow')) ?></button>
                        <?php else: ?>
                            <span class="sh-hint"><?= e($hint($row)) ?></span>
                        <?php endif ?>
                        </td>
                    </tr>
                <?php endforeach ?>
                </tbody>
            </table>
        </div>
        <div class="sh-footer">
            <button type="button" class="btn btn-default" data-request="onClear" data-request-confirm="<?= e($t('confirm_clear')) ?>"><i class="icon-trash"></i> <?= e($t('clear')) ?></button>
        </div>
    <?php endif ?>
</div>
