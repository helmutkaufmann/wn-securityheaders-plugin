<?php $t = fn ($k, $r = []) => trans('mercator.securityheaders::lang.violations.' . $k, $r); ?>
<div class="padded-container">
    <p><?= e($t('intro')) ?></p>
    <?php if ($rows->isEmpty()): ?>
        <p><em><?= e($t('empty')) ?></em></p>
    <?php else: ?>
        <table class="table data">
            <thead><tr>
                <?php foreach (['page', 'directive', 'blocked', 'hits', 'last'] as $c): ?><th><?= e($t($c)) ?></th><?php endforeach ?>
            </tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr>
                    <td><?= e($row->page) ?></td>
                    <td><code><?= e($row->directive) ?></code></td>
                    <td><code><?= e($row->blocked) ?></code>
                    <?php if ($this->allowable($row)): ?>
                        <br><button class="btn btn-xs btn-secondary" style="margin-top:6px"
                            data-request="onAllow" data-request-data="id: <?= (int) $row->id ?>"
                            data-request-confirm="<?= e($t($row->directive === 'script-src' ? 'confirm_script' : 'confirm', ['source' => $row->blocked, 'directive' => $row->directive])) ?>"
                        ><?= e($t('allow')) ?></button>
                    <?php endif ?>
                    </td>
                    <td><?= (int) $row->hits ?></td>
                    <td><?= e($row->updated_at) ?></td>
                </tr>
            <?php endforeach ?>
            </tbody>
        </table>
        <button class="btn btn-danger" data-request="onClear" data-request-confirm="<?= e($t('confirm_clear')) ?>"><?= e($t('clear')) ?></button>
    <?php endif ?>
</div>
